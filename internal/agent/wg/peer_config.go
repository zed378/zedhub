package wg

import (
	"bytes"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/agent/admission"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// peerPathState records the path-managed peer set belonging to one MuxBind
// (P2-06 section 10). A new MuxBind starts with an empty managed set.
type peerPathState struct {
	bind    *MuxBind
	managed map[wgtypes.Key]bool
}

func (s *peerPathState) syncBind(mux *MuxBind) {
	if s.bind != mux {
		s.bind = mux
		s.managed = nil
	}
}

func hasPathManagedPeers(peers []admission.WireGuardPeer) bool {
	for _, p := range peers {
		if p.PathManaged {
			return true
		}
	}
	return false
}

func checkPathManagedSupport(backend Backend, mux *MuxBind, peers []admission.WireGuardPeer) error {
	if !hasPathManagedPeers(peers) {
		return nil
	}
	if backend != BackendUserspace || mux == nil {
		return fmt.Errorf("%w: path-managed peers require userspace backend with MuxBind", ErrInvalidConfig)
	}
	return nil
}

func clonePeerSpecs(peers []admission.WireGuardPeer) []admission.WireGuardPeer {
	out := make([]admission.WireGuardPeer, len(peers))
	for i, p := range peers {
		out[i] = p
		out[i].AllowedIPs = slices.Clone(p.AllowedIPs)
		out[i].Routes = slices.Clone(p.Routes)
		out[i].ExitRoutes = slices.Clone(p.ExitRoutes)
		if p.Endpoint != nil {
			ep := *p.Endpoint
			out[i].Endpoint = &ep
		}
	}
	return out
}

func (s *peerPathState) retiring(wanted []admission.WireGuardPeer) []wgtypes.Key {
	if len(s.managed) == 0 {
		return nil
	}
	stayManaged := make(map[wgtypes.Key]bool, len(wanted))
	for _, p := range wanted {
		if p.PathManaged {
			stayManaged[wgtypes.Key(p.PublicKey)] = true
		}
	}
	var out []wgtypes.Key
	for key := range s.managed {
		if !stayManaged[key] {
			out = append(out, key)
		}
	}
	slices.SortFunc(out, func(a, b wgtypes.Key) int {
		return bytes.Compare(a[:], b[:])
	})
	return out
}

func removePeersConfig(actual []wgtypes.Peer, retiring []wgtypes.Key) (wgtypes.Config, []wgtypes.Peer) {
	if len(retiring) == 0 {
		return wgtypes.Config{}, actual
	}
	retireSet := make(map[wgtypes.Key]bool, len(retiring))
	for _, key := range retiring {
		retireSet[key] = true
	}
	var cfg wgtypes.Config
	remaining := make([]wgtypes.Peer, 0, len(actual))
	for _, p := range actual {
		if retireSet[p.PublicKey] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
			continue
		}
		remaining = append(remaining, p)
	}
	return cfg, remaining
}

func (s *peerPathState) unregisterRetiring(mux *MuxBind, retiring []wgtypes.Key) {
	for _, key := range retiring {
		if mux != nil {
			mux.UnregisterPeerPath(key)
		}
		delete(s.managed, key)
	}
}

func (s *peerPathState) registerManaged(mux *MuxBind, wanted []admission.WireGuardPeer) ([]admission.WireGuardPeer, map[wgtypes.Key]bool, error) {
	prevManaged := maps.Clone(s.managed)
	resolved := clonePeerSpecs(wanted)
	if mux == nil {
		if hasPathManagedPeers(resolved) {
			return nil, nil, fmt.Errorf("%w: path-managed peers require userspace backend with MuxBind", ErrInvalidConfig)
		}
		return resolved, prevManaged, nil
	}
	var newlyRegistered []wgtypes.Key
	for i := range resolved {
		if !resolved[i].PathManaged {
			continue
		}
		key := wgtypes.Key(resolved[i].PublicKey)
		ap, err := mux.RegisterPeerPath(resolved[i].PublicKey)
		if err != nil {
			// None of newlyRegistered have been sent to WireGuard yet.
			for _, regKey := range newlyRegistered {
				mux.UnregisterPeerPath(regKey)
			}
			return nil, nil, err
		}
		if !s.managed[key] {
			newlyRegistered = append(newlyRegistered, key)
		}
		// Ignore the caller's Endpoint field for WireGuard without mutating it.
		resolved[i].Endpoint = &ap
	}
	if len(newlyRegistered) > 0 {
		if s.managed == nil {
			s.managed = make(map[wgtypes.Key]bool, len(newlyRegistered))
		}
		for _, key := range newlyRegistered {
			s.managed[key] = true
		}
	}
	return resolved, prevManaged, nil
}

// resolveManagedForVerify substitutes each path-managed peer's synthetic
// endpoint without registering anything (P2-06 section 10).
func resolveManagedForVerify(mux *MuxBind, wanted []admission.WireGuardPeer) ([]admission.WireGuardPeer, error) {
	resolved := clonePeerSpecs(wanted)
	for i := range resolved {
		if !resolved[i].PathManaged {
			continue
		}
		if mux == nil {
			return nil, fmt.Errorf("%w: path-managed peers require userspace backend with MuxBind", ErrInvalidConfig)
		}
		ap, ok := mux.peerSyntheticAddr(resolved[i].PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: path-managed peer is not registered", ErrVerificationMismatch)
		}
		resolved[i].Endpoint = &ap
	}
	return resolved, nil
}

// planAndApply reconciles peer paths in order: remove retiring managed peers
// from WireGuard, unregister them from MuxBind, register new managed peers,
// then apply remaining WireGuard changes (P2-06 section 10).
func (s *peerPathState) planAndApply(
	actual []wgtypes.Peer,
	wanted []admission.WireGuardPeer,
	pinnedEndpoints map[wgtypes.Key]bool,
	mux *MuxBind,
	extra wgtypes.Config,
	configure func(wgtypes.Config) error,
) (map[wgtypes.Key]bool, error) {
	s.syncBind(mux)
	retiring := s.retiring(wanted)
	removeCfg, remaining := removePeersConfig(actual, retiring)
	if len(removeCfg.Peers) > 0 {
		if err := configure(removeCfg); err != nil {
			return nil, err
		}
		for _, p := range removeCfg.Peers {
			delete(pinnedEndpoints, p.PublicKey)
		}
	}
	s.unregisterRetiring(mux, retiring)

	resolved, prevManaged, err := s.registerManaged(mux, wanted)
	if err != nil {
		return nil, err
	}

	cfg := peerConfigWithManaged(remaining, resolved, pinnedEndpoints, prevManaged)
	cfg.PrivateKey = extra.PrivateKey
	cfg.ListenPort = extra.ListenPort
	cfg.FirewallMark = extra.FirewallMark
	if cfg.PrivateKey != nil || cfg.ListenPort != nil || cfg.FirewallMark != nil || len(cfg.Peers) > 0 {
		if err := configure(cfg); err != nil {
			// Retain newly registered keys in s.managed so the next Apply can
			// clean them up if the failed configure outcome is unknown.
			return nil, err
		}
	}

	nextPinned := make(map[wgtypes.Key]bool, len(wanted))
	for _, p := range wanted {
		nextPinned[wgtypes.Key(p.PublicKey)] = !p.PathManaged && p.Endpoint != nil
	}
	return nextPinned, nil
}

// peerConfig builds the wgctrl boundary configuration for P1-09.
func peerConfig(actual []wgtypes.Peer, wanted []admission.WireGuardPeer, pinnedEndpoints map[wgtypes.Key]bool) wgtypes.Config {
	return peerConfigWithManaged(actual, wanted, pinnedEndpoints, nil)
}

func peerConfigWithManaged(actual []wgtypes.Peer, wanted []admission.WireGuardPeer, pinnedEndpoints map[wgtypes.Key]bool, prevManaged map[wgtypes.Key]bool) wgtypes.Config {
	// ADR-029/055, U233: removing all peers destroys live sessions. Reconcile
	// only changed fields; an unspecified endpoint preserves authenticated roaming.
	cfg := wgtypes.Config{}
	byKey := make(map[wgtypes.Key]wgtypes.Peer, len(actual))
	wantKeys := make(map[wgtypes.Key]bool, len(wanted))
	for _, p := range wanted {
		wantKeys[wgtypes.Key(p.PublicKey)] = true
	}
	for _, p := range actual {
		byKey[p.PublicKey] = p
		if !wantKeys[p.PublicKey] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	for _, p := range wanted {
		pc := wgtypes.PeerConfig{PublicKey: wgtypes.Key(p.PublicKey), ReplaceAllowedIPs: true}
		if p.Endpoint != nil {
			pc.Endpoint = net.UDPAddrFromAddrPort(*p.Endpoint)
		}
		for _, prefix := range p.Prefixes() {
			pc.AllowedIPs = append(pc.AllowedIPs, net.IPNet{IP: net.IP(prefix.Addr().AsSlice()), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())})
		}
		got, exists := byKey[pc.PublicKey]
		wasManaged := prevManaged[pc.PublicKey]
		// P2-06 section 10: wireguard-go chooses roaming only at peer creation,
		// so form changes between path-managed and unmanaged (or retrying after
		// a failed replacement) remove and re-add the peer with full AllowedIPs.
		// ADR-055 / U233: nil cannot clear a pinned endpoint through wgctrl.
		if exists && (p.PathManaged != wasManaged ||
			(p.PathManaged && !isStrictSyntheticUDPAddr(got.Endpoint)) ||
			(!p.PathManaged && p.Endpoint == nil && pinnedEndpoints[pc.PublicKey])) {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: pc.PublicKey, Remove: true})
			exists = false
		}
		if exists {
			if sameAllowedIPs(got.AllowedIPs, p.Prefixes()) {
				pc.ReplaceAllowedIPs = false
				pc.AllowedIPs = nil
			}
			if pc.Endpoint != nil && got.Endpoint != nil && pc.Endpoint.String() == got.Endpoint.String() {
				pc.Endpoint = nil
			}
			if !pc.ReplaceAllowedIPs && pc.Endpoint == nil {
				continue
			}
		}
		cfg.Peers = append(cfg.Peers, pc)
	}
	return cfg
}

func isStrictSyntheticUDPAddr(ep *net.UDPAddr) bool {
	if ep == nil || ep.Zone != "" || ep.Port <= 0 || ep.Port > 65535 {
		return false
	}
	addr, ok := netip.AddrFromSlice(ep.IP)
	if !ok || addr.Is4In6() {
		return false
	}
	return isStrictSyntheticAddrPort(netip.AddrPortFrom(addr, uint16(ep.Port))) // #nosec G115 -- port range checked
}

func sameAllowedIPs(actual []net.IPNet, wanted []netip.Prefix) bool {
	if len(actual) != len(wanted) {
		return false
	}
	seen := make(map[netip.Prefix]bool, len(actual))
	for _, p := range actual {
		addr, ok := netip.AddrFromSlice(p.IP)
		ones, bits := p.Mask.Size()
		if !ok || bits != addr.Unmap().BitLen() {
			return false
		}
		seen[netip.PrefixFrom(addr.Unmap(), ones)] = true
	}
	for _, p := range wanted {
		if !seen[p] {
			return false
		}
	}
	return true
}

// splitLocalConflicts leaves out the routes that overlap a network of this host:
// its own LAN goes first (ADR-214 point 2).
func splitLocalConflicts(routes, local []netip.Prefix) (install, conflicts []netip.Prefix) {
	for _, r := range routes {
		if slices.ContainsFunc(local, r.Overlaps) {
			conflicts = append(conflicts, r)
		} else {
			install = append(install, r)
		}
	}
	return install, conflicts
}
