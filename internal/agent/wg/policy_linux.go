//go:build linux

package wg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"golang.org/x/sys/unix"
)

// Policy routing of the agent (ADR-216, initial values). The rules come before
// the main table, in this order: the own sockets go to the main table, then come
// the peers and their subnets, then the LAN if the user allows it, and last the
// exit. Each table has the number of its rule. DNS never goes to a LAN resolver
// while an exit is selected.
const (
	bypassPriority uint32 = 5180
	overlayTable   uint32 = 5185
	lanDNSPriority uint32 = 5190
	lanTable       uint32 = 5195
	exitTable      uint32 = 5200

	policyMetric uint32 = 100
	// backstopMetric keeps the last route of the exit table behind the tunnel.
	backstopMetric uint32 = 32700
)

// SetExit takes over the choice of an exit and applies its routing at once, also
// without a device. Traffic is blocked until Apply gives a peer the default
// route, and it stays blocked when the device or the agent goes away.
func (m *Manager) SetExit(ctx context.Context, exit ExitRouting) error {
	if err := m.mu.lock(ctx); err != nil {
		return err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, false); err != nil {
		return err
	}
	if err := m.ensureNetlinkLocked(); err != nil {
		return err
	}
	ifindex, err := m.activeLinkLocked()
	if err != nil {
		return err
	}
	m.exit = exit
	return m.reconcilePolicyLocked(ifindex)
}

// LocalNetworks returns the networks that this host is directly attached to.
func (m *Manager) LocalNetworks(ctx context.Context) ([]netip.Prefix, error) {
	if err := m.mu.lock(ctx); err != nil {
		return nil, err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, false); err != nil {
		return nil, err
	}
	if err := m.ensureNetlinkLocked(); err != nil {
		return nil, err
	}
	info, err := m.nl.getLinkByName(m.ifname)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	addrs, err := m.nl.listOtherAddrs(info.Index)
	if err != nil {
		return nil, err
	}
	for i, p := range addrs {
		addrs[i] = p.Masked()
	}
	return addrs, nil
}

// activeLinkLocked returns the index of the own link, or 0 if it cannot carry
// routes.
func (m *Manager) activeLinkLocked() (int32, error) {
	if !m.owned {
		return 0, nil
	}
	info, err := m.nl.getLinkByName(m.ifname)
	if errors.Is(err, os.ErrNotExist) || err == nil && info.Flags&unix.IFF_UP == 0 {
		return 0, nil
	}
	return info.Index, err
}

func (m *Manager) desiredRules(device bool) []rule {
	var out []rule
	for _, v6 := range []bool{false, true} {
		if device || m.exit.Selected {
			out = append(out, rule{v6: v6, priority: bypassPriority, mark: bypass.Mark, table: unix.RT_TABLE_MAIN})
		}
		if device {
			out = append(out, rule{v6: v6, priority: overlayTable, table: overlayTable})
		}
		if !m.exit.Selected {
			continue
		}
		if m.exit.AllowLAN {
			for _, protocol := range []uint8{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
				out = append(out, rule{v6: v6, priority: lanDNSPriority, table: exitTable, protocol: protocol, dport: 53})
			}
			out = append(out, rule{v6: v6, priority: lanTable, table: lanTable})
		}
		out = append(out, rule{v6: v6, priority: exitTable, table: exitTable})
	}
	return out
}

// desiredPolicyRoutes returns the routes of the exit and the LAN table.
func (m *Manager) desiredPolicyRoutes(ifindex int32) ([]route, error) {
	if !m.exit.Selected {
		return nil, nil
	}
	lo, err := m.nl.getLinkByName("lo")
	if err != nil {
		return nil, fmt.Errorf("query loopback: %w", err)
	}
	v4, v6 := netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	out := []route{
		// A blackhole would also drop what the agent receives, because the loose
		// reverse path filter of IPv4 needs a unicast route to the sender.
		{table: exitTable, typ: unix.RTN_UNICAST, oif: lo.Index, dst: v4, metric: backstopMetric},
		{table: exitTable, typ: unix.RTN_BLACKHOLE, dst: v6, metric: backstopMetric},
	}
	if ifindex > 0 {
		// Both families, also a blocked one: the packet filter refuses it.
		for _, dst := range []netip.Prefix{v4, v6} {
			out = append(out, route{table: exitTable, typ: unix.RTN_UNICAST, oif: ifindex, dst: dst, metric: policyMetric})
		}
	}
	if !m.exit.AllowLAN {
		return out, nil
	}
	addrs, err := m.nl.dumpAddrs()
	if err != nil {
		return nil, fmt.Errorf("list host networks: %w", err)
	}
	own, err := m.nl.getLinkByName(m.ifname)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seen := make(map[netip.Prefix]bool)
	for _, a := range addrs {
		dst := a.prefix.Masked()
		if a.ifindex == lo.Index || a.ifindex == own.Index || dst.IsSingleIP() || seen[dst] {
			continue
		}
		seen[dst] = true
		r := route{table: lanTable, typ: unix.RTN_UNICAST, oif: a.ifindex, dst: dst, metric: policyMetric}
		if dst.Addr().Is4() {
			r.src = a.prefix.Addr()
		}
		out = append(out, r)
	}
	return out, nil
}

func (m *Manager) listPolicyRoutesLocked() ([]route, error) {
	all, err := m.nl.dumpRoutes()
	if err != nil {
		return nil, fmt.Errorf("list routes: %w", err)
	}
	var out []route
	for _, r := range all {
		if r.table == exitTable || r.table == lanTable {
			out = append(out, r.route)
		}
	}
	return out, nil
}

// reconcilePolicyLocked adds routes before the rules that lead to them, and
// removes routes after these rules, so no step opens a way around the exit.
func (m *Manager) reconcilePolicyLocked(ifindex int32) error {
	routes, err := m.desiredPolicyRoutes(ifindex)
	if err != nil {
		return err
	}
	current, err := m.listPolicyRoutesLocked()
	if err != nil {
		return err
	}
	for _, r := range routes {
		if slices.Contains(current, r) {
			continue
		}
		// The network of a LAN route can go away at any time. Without the route
		// the traffic is blocked, and the next check tries again.
		if err := m.nl.changeRoute(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE, r); err != nil && r.table != lanTable {
			return fmt.Errorf("add exit route: %w", err)
		}
	}
	rules := m.desiredRules(ifindex > 0)
	have, err := m.nl.listRules()
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	for _, r := range rules {
		if !slices.Contains(have, r) {
			if err := m.nl.addRule(r); err != nil {
				return fmt.Errorf("add rule %d: %w", r.priority, err)
			}
		}
	}
	for _, r := range have {
		if !slices.Contains(rules, r) {
			if err := m.nl.delRule(r); err != nil {
				return fmt.Errorf("delete rule %d: %w", r.priority, err)
			}
		}
	}
	for _, r := range current {
		if !slices.Contains(routes, r) {
			if err := m.nl.delRoute(r); err != nil {
				return fmt.Errorf("delete exit route: %w", err)
			}
		}
	}
	return nil
}

// verifyPolicyLocked checks everything that keeps traffic from going around the
// tunnel. A LAN route may be missing, but none may be there without a reason.
func (m *Manager) verifyPolicyLocked(ifindex int32) error {
	routes, err := m.desiredPolicyRoutes(ifindex)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerificationMismatch, err)
	}
	current, err := m.listPolicyRoutesLocked()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerificationMismatch, err)
	}
	for _, r := range routes {
		if r.table == exitTable && !slices.Contains(current, r) {
			return fmt.Errorf("%w: exit route missing", ErrVerificationMismatch)
		}
	}
	for _, r := range current {
		if !slices.Contains(routes, r) {
			return fmt.Errorf("%w: unexpected exit route", ErrVerificationMismatch)
		}
	}
	rules := m.desiredRules(ifindex > 0)
	have, err := m.nl.listRules()
	if err != nil {
		return fmt.Errorf("%w: list rules: %w", ErrVerificationMismatch, err)
	}
	if len(have) != len(rules) || slices.ContainsFunc(rules, func(r rule) bool { return !slices.Contains(have, r) }) {
		return fmt.Errorf("%w: routing rules diverge", ErrVerificationMismatch)
	}
	return nil
}
