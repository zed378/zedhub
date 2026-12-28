package controlproto

import (
	"fmt"
	"net/netip"

	"github.com/zed378/zedhub/internal/dnsconf"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// DNSMinor is the first protocol 1.x that carries names and a DnsConfig (ADR-209).
const DNSMinor = 4

// ValidateDNSFields checks the names of a view or delta and its DNS configuration.
// Only a delta may carry an empty configuration, which turns internal DNS off.
func ValidateDNSFields(self *controlv1.SelfNode, peers []*controlv1.PeerView, cfg *controlv1.DnsConfig, delta bool, minor uint32) error {
	named := self.GetNodeName() != ""
	if err := validateNodeName(self.GetNodeName()); err != nil {
		return err
	}
	for _, p := range peers {
		named = named || p.GetNodeName() != ""
		if err := validateNodeName(p.GetNodeName()); err != nil {
			return err
		}
	}
	if minor < DNSMinor && (named || cfg != nil) {
		return fmt.Errorf("%w: DNS fields require protocol 1.4", ErrMalformedMessage)
	}
	if cfg == nil || delta && DNSOff(cfg) {
		return nil
	}
	return validateDNSConfig(cfg)
}

// DNSOff reports whether cfg is the empty configuration.
func DNSOff(cfg *controlv1.DnsConfig) bool {
	return cfg.GetBaseDomain() == "" && cfg.GetNetworkName() == "" && len(cfg.GetOverlayPrefixes()) == 0 && len(cfg.GetSplitRoutes()) == 0
}

func validateNodeName(name string) error {
	if name != "" && !dnsconf.ValidLabel(name) {
		return fmt.Errorf("%w: invalid node_name", ErrInvalidField)
	}
	return nil
}

func validateDNSConfig(cfg *controlv1.DnsConfig) error {
	if hasUnknownFields(cfg.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if dnsconf.ValidateBaseDomain(cfg.BaseDomain) != nil || !dnsconf.ValidLabel(cfg.NetworkName) {
		return fmt.Errorf("%w: invalid DNS domain", ErrInvalidField)
	}
	// ADR-077 and ADR-079 bound the prefixes, so a wrong one cannot take over the
	// reverse names of the whole address space.
	if len(cfg.OverlayPrefixes) != 2 || !validOverlayPrefix(cfg.OverlayPrefixes[0], true, 16) || !validOverlayPrefix(cfg.OverlayPrefixes[1], false, 48) {
		return fmt.Errorf("%w: invalid overlay_prefixes", ErrInvalidField)
	}
	if len(cfg.SplitRoutes) > dnsconf.MaxSplitRoutes {
		return fmt.Errorf("%w: split_routes exceed %d", ErrCollectionLimit, dnsconf.MaxSplitRoutes)
	}
	routes := make([]dnsconf.Route, 0, len(cfg.SplitRoutes))
	for _, r := range cfg.SplitRoutes {
		routes = append(routes, dnsconf.Route{Domain: r.GetDomain(), Servers: r.GetServers()})
	}
	if err := dnsconf.ValidateRoutes(cfg.BaseDomain, routes); err != nil {
		return fmt.Errorf("%w: invalid split_routes", ErrInvalidField)
	}
	return nil
}

func validOverlayPrefix(s string, v4 bool, minBits int) bool {
	p, err := netip.ParsePrefix(s)
	return err == nil && p.Addr().Is4() == v4 && !p.Addr().Is4In6() && p.Bits() >= minBits && p == p.Masked() && p.String() == s
}

// validateUniqueNames refuses a complete view in which a name has two meanings.
func validateUniqueNames(snap *controlv1.NetmapSnapshot) error {
	seen := map[string]struct{}{snap.GetSelf().GetNodeName(): {}}
	for _, p := range snap.GetPeers() {
		if p.GetNodeName() == "" {
			continue
		}
		if _, dup := seen[p.GetNodeName()]; dup {
			return fmt.Errorf("%w: duplicate node_name", ErrInvalidField)
		}
		seen[p.GetNodeName()] = struct{}{}
	}
	return nil
}
