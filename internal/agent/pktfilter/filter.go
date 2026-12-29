// Package pktfilter is the receiving filter for systems without nftables. It
// decides in the agent process, between the tunnel adapter and WireGuard, and
// follows the rules of the nftables table in package filter (ADR-055, ADR-218).
package pktfilter

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
)

// ErrUnsupportedPolicy refuses a policy for a subnet router or an exit: this
// node does not forward traffic (PG-62).
var ErrUnsupportedPolicy = errors.New("pktfilter: forwarding is not supported on this platform")

// Config configures a Filter.
type Config struct {
	InterfaceName string
	// Clock is a monotonic time that also advances while the computer sleeps. A
	// clock that stops would keep the gate open after the lease ended (AB-13).
	Clock func() time.Duration
	// OwnPort is the UDP port of the agent itself. Nothing from it may enter the
	// tunnel: a probe that did would confirm a path that runs inside itself.
	OwnPort uint16
}

// Stats counts packets since the filter was made.
type Stats struct {
	Accepted, Dropped uint64
}

// Filter holds one policy, its gate and the connections that this node opened.
// A new filter drops everything.
type Filter struct {
	ifname  string
	clock   func() time.Duration
	ownPort uint16

	mu     sync.Mutex
	exists bool
	open   bool
	until  time.Duration
	policy admission.FilterPolicy
	rules  rules
	echo   [2]*table[echoKey]
	tcp    [2]*table[flowKey]
	fin    [2]*table[flowKey]
	udp    [2]*table[flowKey]
	stats  Stats
}

var _ filter.Manager = (*Filter)(nil)

// New returns a closed filter without a policy.
func New(cfg Config) (*Filter, error) {
	if err := filter.ValidateInterfaceName(cfg.InterfaceName); err != nil {
		return nil, err
	}
	if cfg.Clock == nil {
		return nil, errors.New("pktfilter: clock is required")
	}
	f := &Filter{ifname: cfg.InterfaceName, clock: cfg.Clock, ownPort: cfg.OwnPort}
	for i := range 2 {
		f.echo[i] = newTable[echoKey](filter.LiveSetMaxEntriesPerFamily)
		f.tcp[i] = newTable[flowKey](filter.FlowSetMaxEntries)
		f.fin[i] = newTable[flowKey](filter.FlowSetMaxEntries)
		f.udp[i] = newTable[flowKey](filter.FlowSetMaxEntries)
	}
	return f, nil
}

// Stats returns the packet counters.
func (f *Filter) Stats() Stats {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats
}

// EnsureClosedTable makes the filter ready with a closed gate. Nothing survives
// the process, so an existing filter is always the one of this agent.
func (f *Filter) EnsureClosedTable(ctx context.Context, allowExistingOwned bool) error {
	return f.change(ctx, func() error {
		if f.exists && !allowExistingOwned {
			return filter.ErrOwnershipCollision
		}
		if !f.exists {
			f.policy, f.rules = admission.FilterPolicy{}, rules{}
		}
		f.exists, f.open = true, false
		f.flush()
		return nil
	})
}

// CloseGate drops every packet from now on.
func (f *Filter) CloseGate(ctx context.Context) error {
	// Closing needs no context: a canceled caller still wants a closed gate.
	f.mu.Lock()
	defer f.mu.Unlock()
	f.open = false
	if !f.exists {
		return filter.ErrOwnershipCollision
	}
	return ctx.Err()
}

// FlushLiveSets forgets the echo requests and connections of this node.
func (f *Filter) FlushLiveSets(ctx context.Context) error {
	return f.change(ctx, func() error {
		if err := f.requireClosed(); err != nil {
			return err
		}
		f.flush()
		return nil
	})
}

// ReplaceSets installs a policy. Connections stay, because each packet is
// checked against the new permissions (ADR-204).
func (f *Filter) ReplaceSets(ctx context.Context, policy admission.FilterPolicy) error {
	if len(policy.RouteIn4)+len(policy.RouteIn6)+len(policy.ExitIn4)+len(policy.ExitIn6)+len(policy.ExitOut4)+len(policy.ExitOut6) > 0 {
		return ErrUnsupportedPolicy
	}
	// The renderer has the bounds and the checks of every set. Using it keeps
	// both filters from accepting different policies.
	if _, err := filter.RenderReplaceSets(filter.DefaultTableName, policy); err != nil {
		return err
	}
	policy = clonePolicy(policy)
	compiled := compile(policy)
	return f.change(ctx, func() error {
		if err := f.requireClosed(); err != nil {
			return err
		}
		f.policy, f.rules = policy, compiled
		f.echo[0].clear()
		f.echo[1].clear()
		return nil
	})
}

// VerifyStaticSets confirms the installed policy and the state of the gate.
func (f *Filter) VerifyStaticSets(ctx context.Context, policy admission.FilterPolicy, gateOpenIF string) (*filter.TableSnapshot, error) {
	var snap *filter.TableSnapshot
	err := f.change(ctx, func() error {
		if !f.exists || !equalPolicy(f.policy, policy) {
			return fmt.Errorf("%w: policy differs", filter.ErrReadbackMismatch)
		}
		now := f.clock()
		open := f.isOpen(now)
		if open != (gateOpenIF != "") || open && gateOpenIF != f.ifname {
			return fmt.Errorf("%w: gate state differs", filter.ErrReadbackMismatch)
		}
		snap = &filter.TableSnapshot{Self4: f.policy.Self4, Self6: f.policy.Self6, Peer4: f.policy.Peer4, Peer6: f.policy.Peer6}
		if open {
			snap.GateOpen, snap.GateTimeout = []string{f.ifname}, f.until-now
		}
		return nil
	})
	return snap, err
}

// OpenGate lets permitted packets pass until ttl ends.
func (f *Filter) OpenGate(ctx context.Context, ttl time.Duration) error {
	if ttl < time.Millisecond || ttl > filter.MaxGateTimeout {
		return fmt.Errorf("%w: invalid gate timeout", filter.ErrTransactionFailed)
	}
	return f.change(ctx, func() error {
		if err := f.requireClosed(); err != nil {
			return err
		}
		f.open, f.until = true, f.clock()+ttl
		return nil
	})
}

// DeleteTable forgets the policy. The filter stays in the path and drops
// everything.
func (f *Filter) DeleteTable(ctx context.Context) error {
	return f.change(ctx, func() error {
		if !f.exists {
			return nil
		}
		if err := f.requireClosed(); err != nil {
			return err
		}
		f.exists, f.policy, f.rules = false, admission.FilterPolicy{}, rules{}
		f.flush()
		return nil
	})
}

func (f *Filter) change(ctx context.Context, do func() error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", filter.ErrTransactionFailed, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return do()
}

func (f *Filter) requireClosed() error {
	if !f.exists {
		return filter.ErrOwnershipCollision
	}
	if f.isOpen(f.clock()) {
		return fmt.Errorf("%w: operation requires closed gate", filter.ErrReadbackMismatch)
	}
	return nil
}

func (f *Filter) isOpen(now time.Duration) bool { return f.exists && f.open && now < f.until }

func (f *Filter) flush() {
	for i := range 2 {
		f.echo[i].clear()
		f.tcp[i].clear()
		f.fin[i].clear()
		f.udp[i].clear()
	}
}

func clonePolicy(p admission.FilterPolicy) admission.FilterPolicy {
	return admission.FilterPolicy{
		Self4: slices.Clone(p.Self4), Self6: slices.Clone(p.Self6),
		Peer4: slices.Clone(p.Peer4), Peer6: slices.Clone(p.Peer6),
		GrantIn4: slices.Clone(p.GrantIn4), GrantIn6: slices.Clone(p.GrantIn6),
		GrantOut4: slices.Clone(p.GrantOut4), GrantOut6: slices.Clone(p.GrantOut6),
		TCPIn4: slices.Clone(p.TCPIn4), TCPIn6: slices.Clone(p.TCPIn6),
		TCPOut4: slices.Clone(p.TCPOut4), TCPOut6: slices.Clone(p.TCPOut6),
		UDPIn4: slices.Clone(p.UDPIn4), UDPIn6: slices.Clone(p.UDPIn6),
		UDPOut4: slices.Clone(p.UDPOut4), UDPOut6: slices.Clone(p.UDPOut6),
		RouteOut4: slices.Clone(p.RouteOut4), RouteOut6: slices.Clone(p.RouteOut6),
	}
}

func equalPolicy(a, b admission.FilterPolicy) bool {
	return len(b.RouteIn4)+len(b.RouteIn6)+len(b.ExitIn4)+len(b.ExitIn6)+len(b.ExitOut4)+len(b.ExitOut6) == 0 &&
		sameSet(a.Self4, b.Self4) && sameSet(a.Self6, b.Self6) &&
		sameSet(a.Peer4, b.Peer4) && sameSet(a.Peer6, b.Peer6) &&
		sameSet(a.GrantIn4, b.GrantIn4) && sameSet(a.GrantIn6, b.GrantIn6) &&
		sameSet(a.GrantOut4, b.GrantOut4) && sameSet(a.GrantOut6, b.GrantOut6) &&
		sameSet(a.TCPIn4, b.TCPIn4) && sameSet(a.TCPIn6, b.TCPIn6) &&
		sameSet(a.TCPOut4, b.TCPOut4) && sameSet(a.TCPOut6, b.TCPOut6) &&
		sameSet(a.UDPIn4, b.UDPIn4) && sameSet(a.UDPIn6, b.UDPIn6) &&
		sameSet(a.UDPOut4, b.UDPOut4) && sameSet(a.UDPOut6, b.UDPOut6) &&
		sameSet(a.RouteOut4, b.RouteOut4) && sameSet(a.RouteOut6, b.RouteOut6)
}

// sameSet ignores the order, as the kernel does for nftables sets.
func sameSet[T comparable](a, b []T) bool {
	index := func(in []T) map[T]struct{} {
		out := make(map[T]struct{}, len(in))
		for _, e := range in {
			out[e] = struct{}{}
		}
		return out
	}
	return len(a) == len(b) && maps.Equal(index(a), index(b))
}

type pair struct{ src, dst netip.Addr }

// rules is a policy in the form that packets are checked against.
type rules struct {
	self, peer       map[netip.Addr]struct{}
	echoIn, echoOut  map[pair]struct{}
	tcpIn, tcpOut    map[pair][]admission.PortRange
	udpIn, udpOut    map[pair][]admission.PortRange
	routes4, routes6 []admission.RoutePermission
}

func compile(p admission.FilterPolicy) rules {
	r := rules{
		self: map[netip.Addr]struct{}{}, peer: map[netip.Addr]struct{}{},
		echoIn: map[pair]struct{}{}, echoOut: map[pair]struct{}{},
		tcpIn: services(p.TCPIn4, p.TCPIn6), tcpOut: services(p.TCPOut4, p.TCPOut6),
		udpIn: services(p.UDPIn4, p.UDPIn6), udpOut: services(p.UDPOut4, p.UDPOut6),
		routes4: p.RouteOut4, routes6: p.RouteOut6,
	}
	for _, a := range slices.Concat(p.Self4, p.Self6) {
		r.self[a] = struct{}{}
	}
	for _, a := range slices.Concat(p.Peer4, p.Peer6) {
		r.peer[a] = struct{}{}
	}
	for _, g := range p.GrantIn4 {
		r.echoIn[pair{g.Src, g.Dst}] = struct{}{}
	}
	for _, g := range p.GrantIn6 {
		r.echoIn[pair{g.Src, g.Dst}] = struct{}{}
	}
	for _, g := range p.GrantOut4 {
		r.echoOut[pair{g.Src, g.Dst}] = struct{}{}
	}
	for _, g := range p.GrantOut6 {
		r.echoOut[pair{g.Src, g.Dst}] = struct{}{}
	}
	return r
}

func services(sets ...[]admission.ServicePermission) map[pair][]admission.PortRange {
	out := map[pair][]admission.PortRange{}
	for _, set := range sets {
		for _, s := range set {
			key := pair{s.Src, s.Dst}
			out[key] = append(out[key], s.Ports)
		}
	}
	return out
}

func allows(set map[pair][]admission.PortRange, key pair, port uint16) bool {
	for _, r := range set[key] {
		if r.From <= port && port <= r.To {
			return true
		}
	}
	return false
}

// routed reports whether src may use dst behind a subnet router. The list is
// short, and only packets to addresses that are no node reach this check.
func (r *rules) routed(src, dst netip.Addr, protocol admission.RuleProtocol, port uint16) bool {
	list := r.routes4
	if src.Is6() {
		list = r.routes6
	}
	for _, e := range list {
		if e.Src == src && e.Protocol == protocol && !dst.Less(e.First) && !e.Last.Less(dst) &&
			(protocol == admission.RuleEcho || e.Ports.From <= port && port <= e.Ports.To) {
			return true
		}
	}
	return false
}
