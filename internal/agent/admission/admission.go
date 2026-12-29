// Package admission validates peer-admission views, enforces hard rule 6
// narrow AllowedIPs (/32 and /128 only), and compiles minimal reciprocal
// WireGuard and receiving-agent filter policies (P1-09, ADR-029, ADR-043,
// ADR-055, ADR-090, ADR-204).
package admission

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

const (
	// OfflineLeaseMax is the maximum offline lifetime granted by an
	// authenticated full snapshot (initial value, ADR-045).
	OfflineLeaseMax = 24 * time.Hour

	// KeyExpiryMargin is the conservative clock-skew safety margin subtracted
	// from controller-issued UTC node-key not_after (initial value, ADR-045).
	KeyExpiryMargin = 5 * time.Minute
)

var (
	// ErrInvalidView reports a malformed, out-of-bounds, or cross-identity view.
	ErrInvalidView = errors.New("admission: invalid view")
	// ErrWideAllowedIPs reports a prefix other than a single host /32 or /128 (AB-03).
	ErrWideAllowedIPs = errors.New("admission: AllowedIPs must contain exact host /32 or /128 addresses only")
	// ErrInvalidEndpoint reports an invalid or over-limit P1 numeric UDP endpoint (ADR-090).
	ErrInvalidEndpoint = errors.New("admission: invalid endpoint")
	// ErrInvalidGrant reports an inbound grant referencing an unknown or mismatched source.
	ErrInvalidGrant = errors.New("admission: invalid inbound echo grant")
)

// NodeLifecycleState mirrors ADR-068 lifecycle wire values.
type NodeLifecycleState uint8

const (
	LifecycleUnspecified NodeLifecycleState = 0
	LifecyclePending     NodeLifecycleState = 1
	LifecycleActive      NodeLifecycleState = 2
	LifecycleExpired     NodeLifecycleState = 3
	LifecycleDisabled    NodeLifecycleState = 4
	LifecycleRemoved     NodeLifecycleState = 5
)

// LocalIdentity identifies the authenticated local node and its Curve25519
// WireGuard public key.
type LocalIdentity struct {
	NetworkID     string
	NodeID        string
	NodePublicKey [32]byte
	// AdvertisedRoutes are the prefixes that the configuration of this host offers.
	// The node forwards nothing else, whatever the controller sends (AB-18).
	AdvertisedRoutes []netip.Prefix
	// Exit is what the host offers and uses as exit traffic (ADR-216).
	Exit LocalExit
}

// LocalExit holds the choices of this host about exit nodes. The rules of the
// controller have no effect beyond them (AB-18).
type LocalExit struct {
	// Selected is the node that the user chose as exit, or empty.
	Selected string
	// OfferIPv4 and OfferIPv6 are the families that this host serves as an exit.
	OfferIPv4, OfferIPv6 bool
	// OwnNetworks are the networks of the other links of an offering host. Exit
	// traffic never enters them.
	OwnNetworks []netip.Prefix
}

// SelfConfig holds the recipient node's own view fields.
type SelfConfig struct {
	NodeID              string
	NetworkID           string
	LifecycleState      NodeLifecycleState
	NodePublicKey       [32]byte
	Addresses           []netip.Prefix
	NodeKeyExpiresUnixS int64
}

// PeerConfig holds one visible peer's minimal reciprocal view (ADR-029, ADR-055).
type PeerConfig struct {
	NodeID              string
	NodePublicKey       [32]byte
	AllowedIPs          []netip.Prefix
	Routes              []netip.Prefix // approved subnet routes behind the peer (ADR-214)
	Endpoints           []netip.AddrPort
	LifecycleState      NodeLifecycleState
	NodeKeyExpiresUnixS int64
	MayInitiateEcho     bool
	PathManaged         bool
}

// InboundGrant holds one explicit inbound ICMP/ICMPv6 Echo Request grant (ADR-043).
type InboundGrant struct {
	GrantID      string
	SourceNodeID string
	SourceIPs    []netip.Prefix
}

// View is a complete candidate netmap view (from a snapshot or materialized
// delta) ready for pre-barrier validation. Digests are fixed 32-byte SHA-256
// values computed per ADR-088.
type View struct {
	NetworkID         string
	RecipientNodeID   string
	HistoryEpoch      uint64
	Seq               uint64
	BaseSeq           uint64
	PolicyRevision    uint64
	IsSnapshot        bool
	LeaseIssuedUnixS  int64
	LeaseExpiresUnixS int64
	// MonotonicDeadline carries process-local receipt authority (ADR-045).
	// It is never serialized or restored as restart authority (ADR-057).
	MonotonicDeadline time.Time
	// BaseDeadline is the end of the snapshot lease and of the own key, without
	// the keys of peers. It is set when expired peers are removed alone
	// (ADR-205); zero means that the first expiry closes the gate.
	BaseDeadline time.Time
	// PeerExpiry marks the installed view again, without its expired peers.
	PeerExpiry     bool
	EnvelopeDigest [32]byte
	AuthDigest     [32]byte
	Self           SelfConfig
	Peers          []PeerConfig
	InboundGrants  []InboundGrant
	// Policy is nil while echo grants decide. Otherwise it alone decides about
	// packets, also when it is empty (ADR-202).
	Policy *PolicyRules
}

// RuleProtocol is what a policy rule permits.
type RuleProtocol uint8

// Protocols of a policy rule (ADR-202).
const (
	RuleEcho RuleProtocol = iota + 1
	RuleTCP
	RuleUDP
)

// PortRange includes both ends.
type PortRange struct{ From, To uint16 }

// PolicyRule permits new connections between this node and one visible peer in
// one address family. Ports are the destination ports, empty exactly for echo.
type PolicyRule struct {
	PeerNodeID string
	IPv6       bool
	Protocol   RuleProtocol
	Ports      []PortRange
}

// PolicyRules holds what the peers may open here and what this node may open.
type PolicyRules struct {
	Inbound  []PolicyRule
	Outbound []PolicyRule
	// What the peers reach behind this node, and what it reaches behind them.
	InboundRoutes, OutboundRoutes []RouteRule
	// What the peers reach through this exit node, and this node through others.
	// Each destination is the internet, not the peer (ADR-216).
	InboundExits, OutboundExits []PolicyRule
}

// RouteRule permits new connections through a subnet router. Destination lies
// behind this node for an inbound rule and behind the peer for an outbound one.
type RouteRule struct {
	PeerNodeID  string
	Destination netip.Prefix
	Protocol    RuleProtocol
	Ports       []PortRange
}

// ServicePermission allows Src to open connections to the ports of Dst.
type ServicePermission struct {
	Src, Dst netip.Addr
	Ports    PortRange
}

// RoutePermission allows Src to open connections to a range of addresses behind a
// subnet router. Ports is empty for echo.
type RoutePermission struct {
	Src         netip.Addr
	First, Last netip.Addr
	Protocol    RuleProtocol
	Ports       PortRange
}

// ExitPermission allows Src to open connections to the internet through an exit
// node. Ports is empty for echo.
type ExitPermission struct {
	Src      netip.Addr
	Protocol RuleProtocol
	Ports    PortRange
}

// AddressPair4 is an ordered (source, destination) IPv4 tuple in grant_in4 / grant_out4.
type AddressPair4 struct {
	Src netip.Addr
	Dst netip.Addr
}

// AddressPair6 is an ordered (source, destination) IPv6 tuple in grant_in6 / grant_out6.
type AddressPair6 struct {
	Src netip.Addr
	Dst netip.Addr
}

// FilterPolicy is the typed, deduplicated, bounded set representation installed
// into the agent-owned inet nftables table (ADR-055).
type FilterPolicy struct {
	Self4     []netip.Addr
	Self6     []netip.Addr
	Peer4     []netip.Addr
	Peer6     []netip.Addr
	GrantIn4  []AddressPair4
	GrantIn6  []AddressPair6
	GrantOut4 []AddressPair4
	GrantOut6 []AddressPair6
	// Permissions for new TCP and UDP connections (ADR-204), sorted by source,
	// destination and first port.
	TCPIn4, TCPIn6, TCPOut4, TCPOut6 []ServicePermission
	UDPIn4, UDPIn6, UDPOut4, UDPOut6 []ServicePermission
	// Permissions through this router and through others (ADR-214), sorted by
	// source, protocol, first address and first port.
	RouteIn4, RouteIn6, RouteOut4, RouteOut6 []RoutePermission
	// Permissions through this exit and through the selected one (ADR-216), sorted
	// by source, protocol and first port. Without any, ExitDeny is empty.
	ExitIn4, ExitIn6, ExitOut4, ExitOut6 []ExitPermission
	// ExitDeny are the destinations that are not the internet, sorted and without
	// overlaps.
	ExitDeny4, ExitDeny6 []netip.Prefix
	// NATSkip are the subnet routes of an exit node: they keep the source address.
	NATSkip []netip.Prefix
}

// WireGuardPeer is the validated peer configuration applied via wgctrl (ADR-002, Hard rule 6).
type WireGuardPeer struct {
	NodeID     string
	PublicKey  [32]byte
	AllowedIPs []netip.Prefix
	Routes     []netip.Prefix // approved subnet routes, in addition to AllowedIPs
	// ExitRoutes are the default routes of the exit that the user selected, for the
	// address families that the policy allows (ADR-216). Empty for every other peer.
	ExitRoutes  []netip.Prefix
	Endpoint    *netip.AddrPort
	PathManaged bool
}

// Prefixes returns everything that WireGuard accepts from the peer (hard rule 6).
func (p WireGuardPeer) Prefixes() []netip.Prefix {
	return slices.Concat(p.AllowedIPs, p.Routes, p.ExitRoutes)
}

// ValidatedView is an immutable, pre-validated admission plan for the deny barrier.
type ValidatedView struct {
	View                   View
	Self4                  *netip.Addr
	Self6                  *netip.Addr
	SelfPrefixes           []netip.Prefix
	Filter                 FilterPolicy
	Peers                  []WireGuardPeer
	EarliestKeyExpiryUnixS int64
}

// ValidateAllowedIPs verifies that prefixes contain at least one and at most two
// exact host addresses (at most one IPv4 /32 and one IPv6 /128) per ADR-090 and
// Hard rule 6. Any wider, default, multicast, unspecified, or IPv4-mapped IPv6
// prefix is rejected.
func ValidateAllowedIPs(prefixes []netip.Prefix) error {
	_, _, _, err := splitExactHostPrefixes(prefixes)
	return err
}

func splitExactHostPrefixes(prefixes []netip.Prefix) (*netip.Addr, *netip.Addr, []netip.Prefix, error) {
	if len(prefixes) == 0 || len(prefixes) > 2 {
		return nil, nil, nil, fmt.Errorf("%w: expected 1 or 2 host prefixes, got %d", ErrWideAllowedIPs, len(prefixes))
	}
	var v4, v6 *netip.Addr
	normalized := make([]netip.Prefix, 0, len(prefixes))
	for _, pfx := range prefixes {
		if !pfx.IsValid() || !pfx.IsSingleIP() {
			return nil, nil, nil, fmt.Errorf("%w: invalid host prefix", ErrWideAllowedIPs)
		}
		addr := pfx.Addr()
		if addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, nil, nil, fmt.Errorf("%w: disallowed address", ErrWideAllowedIPs)
		}
		canon := netip.PrefixFrom(addr, addr.BitLen())
		if addr.Is4() {
			if v4 != nil {
				return nil, nil, nil, fmt.Errorf("%w: duplicate IPv4 host prefix", ErrWideAllowedIPs)
			}
			a := addr
			v4 = &a
		} else {
			if v6 != nil {
				return nil, nil, nil, fmt.Errorf("%w: duplicate IPv6 host prefix", ErrWideAllowedIPs)
			}
			a := addr
			v6 = &a
		}
		normalized = append(normalized, canon)
	}
	slices.SortFunc(normalized, func(a, b netip.Prefix) int {
		return a.Addr().Compare(b.Addr())
	})
	return v4, v6, normalized, nil
}

// ValidateView validates the complete candidate view against local identity,
// ADR-046/090 bounds, exact /32 and /128 AllowedIPs (AB-03), active lifecycle
// states (AB-12), and grant or policy bindings (ADR-055, ADR-202).
func ValidateView(view View, local LocalIdentity) (*ValidatedView, error) {
	if err := validateViewHeader(view, local); err != nil {
		return nil, err
	}

	selfV4, selfV6, selfPrefixes, err := splitExactHostPrefixes(view.Self.Addresses)
	if err != nil {
		return nil, fmt.Errorf("self addresses: %w", err)
	}
	if view.Self.NodeKeyExpiresUnixS <= 0 {
		return nil, fmt.Errorf("%w: self node_key_expires_unix_s must be positive", ErrInvalidView)
	}

	earliestKeyExp := view.Self.NodeKeyExpiresUnixS

	if len(view.Peers) > controlproto.MaxPeersPerView {
		return nil, fmt.Errorf("%w: peers exceed %d", ErrInvalidView, controlproto.MaxPeersPerView)
	}
	if view.Policy != nil && len(view.InboundGrants) != 0 {
		return nil, ErrInvalidGrant
	}
	if len(view.InboundGrants) > controlproto.MaxInboundGrantsPerView {
		return nil, fmt.Errorf("%w: inbound grants exceed %d", ErrInvalidView, controlproto.MaxInboundGrantsPerView)
	}

	if err := validateRoutes(view.Peers, selfPrefixes); err != nil {
		return nil, err
	}

	seenPeerIDs := make(map[string]peerAddrs, len(view.Peers))
	seenKeys := make(map[[32]byte]struct{}, len(view.Peers)+1)
	seenKeys[local.NodePublicKey] = struct{}{}
	seenAddrs := make(map[netip.Addr]struct{}, len(view.Peers)*2+2)
	if selfV4 != nil {
		seenAddrs[*selfV4] = struct{}{}
	}
	if selfV6 != nil {
		seenAddrs[*selfV6] = struct{}{}
	}

	wgPeers := make([]WireGuardPeer, 0, len(view.Peers))
	var policy FilterPolicy
	if selfV4 != nil {
		policy.Self4 = []netip.Addr{*selfV4}
	}
	if selfV6 != nil {
		policy.Self6 = []netip.Addr{*selfV6}
	}

	for _, peer := range view.Peers {
		if err := controlproto.ValidateCanonicalUUID(peer.NodeID); err != nil {
			return nil, fmt.Errorf("%w: peer node_id: %w", ErrInvalidView, err)
		}
		if peer.NodeID == local.NodeID {
			return nil, fmt.Errorf("%w: peer list contains self", ErrInvalidView)
		}
		if _, dup := seenPeerIDs[peer.NodeID]; dup {
			return nil, fmt.Errorf("%w: duplicate peer node_id", ErrInvalidView)
		}
		if peer.LifecycleState != LifecycleActive {
			return nil, fmt.Errorf("%w: non-active peer admitted in P1", ErrInvalidView)
		}
		if peer.NodePublicKey == ([32]byte{}) {
			return nil, fmt.Errorf("%w: zero peer node_public_key", ErrInvalidView)
		}
		if _, dupKey := seenKeys[peer.NodePublicKey]; dupKey {
			return nil, fmt.Errorf("%w: duplicate or self node_public_key", ErrInvalidView)
		}
		seenKeys[peer.NodePublicKey] = struct{}{}

		if peer.NodeKeyExpiresUnixS <= 0 {
			return nil, fmt.Errorf("%w: peer node_key_expires_unix_s must be positive", ErrInvalidView)
		}
		if peer.NodeKeyExpiresUnixS < earliestKeyExp {
			earliestKeyExp = peer.NodeKeyExpiresUnixS
		}

		p4, p6, allowed, err := splitExactHostPrefixes(peer.AllowedIPs)
		if err != nil {
			return nil, fmt.Errorf("peer allowed_ips: %w", err)
		}
		if p4 != nil {
			if _, overlap := seenAddrs[*p4]; overlap {
				return nil, fmt.Errorf("%w: overlapping IPv4 peer address", ErrWideAllowedIPs)
			}
			seenAddrs[*p4] = struct{}{}
			policy.Peer4 = append(policy.Peer4, *p4)
		}
		if p6 != nil {
			if _, overlap := seenAddrs[*p6]; overlap {
				return nil, fmt.Errorf("%w: overlapping IPv6 peer address", ErrWideAllowedIPs)
			}
			seenAddrs[*p6] = struct{}{}
			policy.Peer6 = append(policy.Peer6, *p6)
		}
		seenPeerIDs[peer.NodeID] = peerAddrs{v4: p4, v6: p6}

		// ADR-090: at most one numeric UDP endpoint per peer in P1.
		if len(peer.Endpoints) > 1 {
			return nil, fmt.Errorf("%w: P1 permits at most 1 endpoint per peer", ErrInvalidEndpoint)
		}
		var endpointCopy *netip.AddrPort
		if len(peer.Endpoints) == 1 {
			ep := peer.Endpoints[0]
			if !ep.IsValid() || ep.Port() == 0 || ep.Addr().IsUnspecified() || ep.Addr().IsMulticast() || ep.Addr().Is4In6() || ep.Addr().Zone() != "" {
				return nil, fmt.Errorf("%w: invalid UDP endpoint", ErrInvalidEndpoint)
			}
			endpointCopy = &ep
		}

		// ADR-202: the legacy flag grants nothing when a policy is present.
		if view.Policy == nil && peer.MayInitiateEcho {
			if selfV4 != nil && p4 != nil {
				policy.GrantOut4 = append(policy.GrantOut4, AddressPair4{Src: *selfV4, Dst: *p4})
			}
			if selfV6 != nil && p6 != nil {
				policy.GrantOut6 = append(policy.GrantOut6, AddressPair6{Src: *selfV6, Dst: *p6})
			}
		}

		wgPeers = append(wgPeers, WireGuardPeer{
			NodeID:      peer.NodeID,
			PublicKey:   peer.NodePublicKey,
			AllowedIPs:  allowed,
			Routes:      slices.Clone(peer.Routes),
			Endpoint:    endpointCopy,
			PathManaged: peer.PathManaged,
		})
	}

	if view.Policy != nil {
		if err := policy.compileRules(view, peerAddrs{selfV4, selfV6}, seenPeerIDs, local); err != nil {
			return nil, err
		}
		for i := range wgPeers {
			if wgPeers[i].NodeID == local.Exit.Selected {
				wgPeers[i].ExitRoutes = policy.exitRoutes()
			}
		}
	}

	seenGrantIDs := make(map[string]struct{}, len(view.InboundGrants))
	seenIn4 := make(map[AddressPair4]struct{}, len(view.InboundGrants))
	seenIn6 := make(map[AddressPair6]struct{}, len(view.InboundGrants))

	for _, grant := range view.InboundGrants {
		if err := controlproto.ValidateOpaqueID(grant.GrantID, 1, controlproto.MaxGrantIDBytes); err != nil {
			return nil, fmt.Errorf("%w: grant_id: %w", ErrInvalidGrant, err)
		}
		if _, dup := seenGrantIDs[grant.GrantID]; dup {
			return nil, fmt.Errorf("%w: duplicate grant_id", ErrInvalidGrant)
		}
		seenGrantIDs[grant.GrantID] = struct{}{}

		if err := controlproto.ValidateCanonicalUUID(grant.SourceNodeID); err != nil {
			return nil, fmt.Errorf("%w: source_node_id: %w", ErrInvalidGrant, err)
		}
		peerAddrs, ok := seenPeerIDs[grant.SourceNodeID]
		if !ok {
			return nil, fmt.Errorf("%w: source_node_id not in active peer view", ErrInvalidGrant)
		}
		g4, g6, _, err := splitExactHostPrefixes(grant.SourceIPs)
		if err != nil {
			return nil, fmt.Errorf("%w: source_ips: %w", ErrInvalidGrant, err)
		}
		if g4 != nil {
			if peerAddrs.v4 == nil || *g4 != *peerAddrs.v4 {
				return nil, fmt.Errorf("%w: grant IPv4 does not match peer assigned address", ErrInvalidGrant)
			}
			if selfV4 != nil {
				pair := AddressPair4{Src: *g4, Dst: *selfV4}
				if _, exists := seenIn4[pair]; !exists {
					seenIn4[pair] = struct{}{}
					policy.GrantIn4 = append(policy.GrantIn4, pair)
				}
			}
		}
		if g6 != nil {
			if peerAddrs.v6 == nil || *g6 != *peerAddrs.v6 {
				return nil, fmt.Errorf("%w: grant IPv6 does not match peer assigned address", ErrInvalidGrant)
			}
			if selfV6 != nil {
				pair := AddressPair6{Src: *g6, Dst: *selfV6}
				if _, exists := seenIn6[pair]; !exists {
					seenIn6[pair] = struct{}{}
					policy.GrantIn6 = append(policy.GrantIn6, pair)
				}
			}
		}
	}

	sortPolicyAndPeers(&policy, wgPeers)
	if len(policy.GrantIn4) > controlproto.MaxInboundGrantsPerView ||
		len(policy.GrantIn6) > controlproto.MaxInboundGrantsPerView ||
		len(policy.GrantOut4) > controlproto.MaxInboundGrantsPerView ||
		len(policy.GrantOut6) > controlproto.MaxInboundGrantsPerView {
		return nil, fmt.Errorf("%w: grant set exceeds %d entries", ErrInvalidView, controlproto.MaxInboundGrantsPerView)
	}

	return &ValidatedView{
		View:                   cloneView(view),
		Self4:                  selfV4,
		Self6:                  selfV6,
		SelfPrefixes:           selfPrefixes,
		Filter:                 policy,
		Peers:                  wgPeers,
		EarliestKeyExpiryUnixS: earliestKeyExp,
	}, nil
}

func validateViewHeader(view View, local LocalIdentity) error {
	if err := controlproto.ValidateCanonicalUUID(local.NetworkID); err != nil {
		return fmt.Errorf("%w: local network_id: %w", ErrInvalidView, err)
	}
	if err := controlproto.ValidateCanonicalUUID(local.NodeID); err != nil {
		return fmt.Errorf("%w: local node_id: %w", ErrInvalidView, err)
	}
	if local.NodePublicKey == ([32]byte{}) {
		return fmt.Errorf("%w: local node_public_key required", ErrInvalidView)
	}
	if view.NetworkID != local.NetworkID || view.RecipientNodeID != local.NodeID {
		return fmt.Errorf("%w: envelope recipient/network mismatch", ErrInvalidView)
	}
	if view.HistoryEpoch == 0 {
		return fmt.Errorf("%w: history_epoch must be >= 1", ErrInvalidView)
	}
	if view.Seq == 0 {
		return fmt.Errorf("%w: seq must be >= 1", ErrInvalidView)
	}
	if view.PolicyRevision == 0 {
		return fmt.Errorf("%w: policy_revision must be >= 1", ErrInvalidView)
	}
	if view.IsSnapshot {
		if view.BaseSeq != 0 {
			return fmt.Errorf("%w: snapshot base_seq must be 0", ErrInvalidView)
		}
		if view.LeaseIssuedUnixS <= 0 || view.LeaseExpiresUnixS <= view.LeaseIssuedUnixS {
			return fmt.Errorf("%w: invalid snapshot lease timestamps", ErrInvalidView)
		}
		// ADR-045 / AB-04: bound seconds before converting to nanoseconds.
		if view.LeaseExpiresUnixS-view.LeaseIssuedUnixS > int64(OfflineLeaseMax/time.Second) {
			return fmt.Errorf("%w: snapshot lease exceeds 24h maximum", ErrInvalidView)
		}
		if view.PeerExpiry {
			return fmt.Errorf("%w: snapshot marked as peer expiry", ErrInvalidView)
		}
	} else {
		if view.PeerExpiry && view.BaseDeadline.IsZero() {
			return fmt.Errorf("%w: peer expiry without base deadline", ErrInvalidView)
		}
		if !view.PeerExpiry && (view.BaseSeq == 0 || view.Seq != view.BaseSeq+1) {
			return fmt.Errorf("%w: invalid delta seq/base_seq", ErrInvalidView)
		}
		if view.LeaseIssuedUnixS != 0 || view.LeaseExpiresUnixS != 0 {
			return fmt.Errorf("%w: delta must not carry lease timestamps", ErrInvalidView)
		}
	}

	if view.Self.NetworkID != local.NetworkID || view.Self.NodeID != local.NodeID {
		return fmt.Errorf("%w: self identity mismatch", ErrInvalidView)
	}
	if view.Self.LifecycleState != LifecycleActive {
		return fmt.Errorf("%w: self lifecycle state is not active", ErrInvalidView)
	}
	if !bytes.Equal(view.Self.NodePublicKey[:], local.NodePublicKey[:]) {
		return fmt.Errorf("%w: self node_public_key mismatch", ErrInvalidView)
	}
	return nil
}

func sortPolicyAndPeers(p *FilterPolicy, peers []WireGuardPeer) {
	slices.SortFunc(p.Peer4, func(a, b netip.Addr) int { return a.Compare(b) })
	slices.SortFunc(p.Peer6, func(a, b netip.Addr) int { return a.Compare(b) })
	slices.SortFunc(p.GrantIn4, comparePair4)
	slices.SortFunc(p.GrantIn6, comparePair6)
	slices.SortFunc(p.GrantOut4, comparePair4)
	slices.SortFunc(p.GrantOut6, comparePair6)
	for _, permissions := range [][]ServicePermission{p.TCPIn4, p.TCPIn6, p.TCPOut4, p.TCPOut6, p.UDPIn4, p.UDPIn6, p.UDPOut4, p.UDPOut6} {
		slices.SortFunc(permissions, func(a, b ServicePermission) int {
			return cmp.Or(a.Src.Compare(b.Src), a.Dst.Compare(b.Dst), cmp.Compare(a.Ports.From, b.Ports.From))
		})
	}
	for _, permissions := range [][]RoutePermission{p.RouteIn4, p.RouteIn6, p.RouteOut4, p.RouteOut6} {
		slices.SortFunc(permissions, CompareRoutes)
	}
	for _, permissions := range [][]ExitPermission{p.ExitIn4, p.ExitIn6, p.ExitOut4, p.ExitOut6} {
		slices.SortFunc(permissions, CompareExits)
	}
	slices.SortFunc(peers, func(a, b WireGuardPeer) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})
}

func comparePair4(a, b AddressPair4) int {
	if c := a.Src.Compare(b.Src); c != 0 {
		return c
	}
	return a.Dst.Compare(b.Dst)
}

func comparePair6(a, b AddressPair6) int {
	if c := a.Src.Compare(b.Src); c != 0 {
		return c
	}
	return a.Dst.Compare(b.Dst)
}

func cloneView(v View) View {
	out := v
	if v.Policy != nil {
		out.Policy = &PolicyRules{
			Inbound: cloneRules(v.Policy.Inbound), Outbound: cloneRules(v.Policy.Outbound),
			InboundRoutes: cloneRouteRules(v.Policy.InboundRoutes), OutboundRoutes: cloneRouteRules(v.Policy.OutboundRoutes),
			InboundExits: cloneRules(v.Policy.InboundExits), OutboundExits: cloneRules(v.Policy.OutboundExits),
		}
	}
	out.Self.Addresses = slices.Clone(v.Self.Addresses)
	out.Peers = make([]PeerConfig, len(v.Peers))
	for i, p := range v.Peers {
		out.Peers[i] = p
		out.Peers[i].AllowedIPs = slices.Clone(p.AllowedIPs)
		out.Peers[i].Routes = slices.Clone(p.Routes)
		out.Peers[i].Endpoints = slices.Clone(p.Endpoints)
	}
	out.InboundGrants = make([]InboundGrant, len(v.InboundGrants))
	for i, g := range v.InboundGrants {
		out.InboundGrants[i] = g
		out.InboundGrants[i].SourceIPs = slices.Clone(g.SourceIPs)
	}
	return out
}

// ComputeSnapshotDeadline calculates the monotonic gate deadline at the moment
// an authenticated full snapshot is accepted (ADR-045, ADR-051).
func ComputeSnapshotDeadline(v *ValidatedView, receivedAtMono time.Time, wallNowUnix int64) (time.Time, bool) {
	if v == nil || !v.View.IsSnapshot {
		return time.Time{}, false
	}
	// ADR-045 / AB-13: conversion and barrier latency must consume the receipt
	// lifetime, never create another deadline from a later clock sample.
	if !v.View.MonotonicDeadline.IsZero() {
		return v.View.MonotonicDeadline, true
	}
	leaseWindow := boundedRemaining(v.View.LeaseExpiresUnixS, v.View.LeaseIssuedUnixS)
	wallLeaseRem := boundedRemaining(v.View.LeaseExpiresUnixS, wallNowUnix)
	wallKeyRem := keyRemaining(v.EarliestKeyExpiryUnixS, wallNowUnix)
	// ADR-045 / AB-13: a slow local clock must not grant more authority than
	// remained at the controller's authenticated snapshot issue time.
	issuedKeyRem := keyRemaining(v.EarliestKeyExpiryUnixS, v.View.LeaseIssuedUnixS)

	ttl := leaseWindow
	if issuedKeyRem < ttl {
		ttl = issuedKeyRem
	}
	if wallLeaseRem < ttl {
		ttl = wallLeaseRem
	}
	if wallKeyRem < ttl {
		ttl = wallKeyRem
	}
	if ttl <= 0 {
		return time.Time{}, false
	}
	return receivedAtMono.Add(ttl), true
}

// ComputeGateTTL computes the conservative remaining lifetime for gate_open
// rounded down to kernel timer precision (milliseconds below 1s, whole seconds
// otherwise). Non-positive lifetime returns 0 (gate must stay closed).
func ComputeGateTTL(deadlineMono, nowMono time.Time, earliestKeyExpiryUnixS, wallNowUnix int64) time.Duration {
	if deadlineMono.IsZero() {
		return 0
	}
	rem := deadlineMono.Sub(nowMono)
	wallKeyRem := keyRemaining(earliestKeyExpiryUnixS, wallNowUnix)
	if wallKeyRem < rem {
		rem = wallKeyRem
	}
	if rem < time.Millisecond {
		return 0
	}
	if rem >= time.Second {
		return rem.Truncate(time.Second)
	}
	return rem.Truncate(time.Millisecond)
}

// ADR-045: no gate can outlive 24 hours; cap in seconds so hostile timestamps
// cannot wrap a time.Duration into an expired or unexpectedly long lease.
func boundedRemaining(cutoff, now int64) time.Duration {
	if cutoff <= now {
		return 0
	}
	const capSeconds = int64(OfflineLeaseMax / time.Second)
	if now <= (1<<63-1)-capSeconds && cutoff > now+capSeconds {
		return OfflineLeaseMax
	}
	return time.Duration(cutoff-now) * time.Second
}

func keyRemaining(expiry, now int64) time.Duration {
	if expiry <= int64(KeyExpiryMargin/time.Second) {
		return 0
	}
	return boundedRemaining(expiry-int64(KeyExpiryMargin/time.Second), now)
}
