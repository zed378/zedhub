package controlproto

import (
	"cmp"
	"fmt"
	"net/netip"
	"strings"

	"github.com/zed378/zedhub/internal/subnet"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// SubnetRoutesMinor is the first protocol 1.x that carries subnet routes (ADR-214).
const SubnetRoutesMinor = 5

// HasRoutes reports whether a view or delta carries anything about subnet routes.
func HasRoutes(peers []*controlv1.PeerView, f *controlv1.PolicyFilter) bool {
	if len(f.GetInboundRouteRules()) != 0 || len(f.GetOutboundRouteRules()) != 0 {
		return true
	}
	for _, p := range peers {
		if len(p.GetRoutes()) != 0 {
			return true
		}
	}
	return false
}

// ValidateRouteFields checks the subnet routes of a view or delta. In a complete
// view each route needs a rule that uses it, and each rule a route or a peer, so
// that a node never learns a route that it may not use (AB-12).
func ValidateRouteFields(peers []*controlv1.PeerView, f *controlv1.PolicyFilter, complete bool, minor uint32) error {
	if !HasRoutes(peers, f) {
		return nil
	}
	if minor < SubnetRoutesMinor {
		return fmt.Errorf("%w: subnet routes require protocol 1.5", ErrMalformedMessage)
	}
	if complete && f == nil {
		return fmt.Errorf("%w: subnet routes need a policy filter", ErrInvalidField)
	}
	var all []netip.Prefix
	byPeer := make(map[string][]netip.Prefix, len(peers))
	for _, p := range peers {
		routes, err := subnet.ParseList(p.GetRoutes())
		if err != nil {
			return fmt.Errorf("%w: invalid peer routes", ErrInvalidField)
		}
		for _, r := range routes {
			// WireGuard would silently move an overlapping prefix to the last peer.
			if subnet.Overlaps(r, all) {
				return fmt.Errorf("%w: routes of two peers overlap", ErrInvalidField)
			}
		}
		all = append(all, routes...)
		byPeer[p.GetNodeId()] = routes
	}
	for _, p := range peers {
		for _, s := range p.GetAllowedIps() {
			if a, err := netip.ParsePrefix(s); err != nil || subnet.Overlaps(a, all) {
				return fmt.Errorf("%w: route covers an overlay address", ErrInvalidField)
			}
		}
	}
	used := make(map[netip.Prefix]struct{}, len(all))
	for outbound, rules := range map[bool][]*controlv1.RouteRule{false: f.GetInboundRouteRules(), true: f.GetOutboundRouteRules()} {
		dests, err := validateRouteRules(rules)
		if err != nil {
			return err
		}
		if !complete {
			continue
		}
		for i, rule := range rules {
			routes, visible := byPeer[rule.PeerNodeId]
			if !visible {
				return fmt.Errorf("%w: route rule references absent peer", ErrInvalidField)
			}
			if !outbound {
				continue
			}
			found := false
			for _, r := range routes {
				if subnet.Within(dests[i], []netip.Prefix{r}) {
					used[r], found = struct{}{}, true
				}
			}
			if !found {
				return fmt.Errorf("%w: route rule outside the routes of the peer", ErrInvalidField)
			}
		}
	}
	if complete && len(used) != len(all) {
		return fmt.Errorf("%w: route without a rule", ErrInvalidField)
	}
	return nil
}

func validateRouteRules(rules []*controlv1.RouteRule) ([]netip.Prefix, error) {
	if len(rules) > MaxPolicyRulesPerDirection {
		return nil, fmt.Errorf("%w: too many route rules", ErrCollectionLimit)
	}
	dests := make([]netip.Prefix, 0, len(rules))
	for i, rule := range rules {
		if err := ValidateCanonicalUUID(rule.GetPeerNodeId()); err != nil {
			return nil, err
		}
		dest, err := subnet.Parse(rule.DestinationPrefix)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid destination_prefix", ErrInvalidField)
		}
		if err := validateRulePorts(rule.Protocol, rule.DestinationPorts); err != nil {
			return nil, err
		}
		if i > 0 {
			prev := rules[i-1]
			if cmp.Or(strings.Compare(prev.PeerNodeId, rule.PeerNodeId), subnet.Compare(dests[i-1], dest), cmp.Compare(prev.Protocol, rule.Protocol)) >= 0 {
				return nil, fmt.Errorf("%w: route rules not strictly ordered", ErrInvalidField)
			}
		}
		dests = append(dests, dest)
	}
	return dests, nil
}

// ValidateSetAdvertisedRoutesRequest accepts an empty list, which withdraws all.
func ValidateSetAdvertisedRoutesRequest(req *controlv1.SetAdvertisedRoutesRequest) error {
	if req == nil || hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: invalid set_advertised_routes", ErrMalformedMessage)
	}
	if len(req.Prefixes) > subnet.MaxPerNode {
		return fmt.Errorf("%w: prefixes exceed %d", ErrCollectionLimit, subnet.MaxPerNode)
	}
	if _, err := subnet.ParseList(req.Prefixes); err != nil {
		return fmt.Errorf("%w: invalid prefixes", ErrInvalidField)
	}
	return nil
}

// ValidateSetAdvertisedRoutesResponse checks the bound of the count.
func ValidateSetAdvertisedRoutesResponse(resp *controlv1.SetAdvertisedRoutesResponse) error {
	if resp == nil || hasUnknownFields(resp.ProtoReflect()) {
		return fmt.Errorf("%w: invalid set_advertised_routes_response", ErrMalformedMessage)
	}
	if resp.AcceptedCount > subnet.MaxPerNode {
		return fmt.Errorf("%w: invalid accepted_count", ErrInvalidField)
	}
	return nil
}
