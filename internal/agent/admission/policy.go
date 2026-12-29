package admission

import (
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/controlproto"
)

type peerAddrs struct {
	v4, v6 *netip.Addr
}

type directionSets struct {
	echo4                  []AddressPair4
	echo6                  []AddressPair6
	tcp4, tcp6, udp4, udp6 []ServicePermission
}

func (p *FilterPolicy) compileRules(view View, self peerAddrs, peers map[string]peerAddrs, local LocalIdentity) error {
	if len(view.Policy.Inbound) > controlproto.MaxPolicyRulesPerDirection || len(view.Policy.Outbound) > controlproto.MaxPolicyRulesPerDirection {
		return ErrInvalidView
	}
	// ADR-029/202: a peer needs a rule in either direction. With unique
	// tuples, two outbound echo rules mean both families are allowed.
	outboundEcho := make(map[string]int, len(peers))
	compile := func(rules []PolicyRule, outbound bool, sets *directionSets) error {
		type ruleKey struct {
			peer     string
			ipv6     bool
			protocol RuleProtocol
		}
		seen := make(map[ruleKey]bool, len(rules))
		for _, rule := range rules {
			key := ruleKey{rule.PeerNodeID, rule.IPv6, rule.Protocol}
			peer, ok := peers[rule.PeerNodeID]
			if !ok || seen[key] || !rule.validPorts() {
				return ErrInvalidView
			}
			seen[key] = true
			src, dst := peer.v4, self.v4
			if rule.IPv6 {
				src, dst = peer.v6, self.v6
			}
			if src == nil || dst == nil {
				return ErrInvalidView
			}
			if outbound {
				src, dst = dst, src
			}
			count := outboundEcho[rule.PeerNodeID]
			if outbound && rule.Protocol == RuleEcho {
				count++
			}
			outboundEcho[rule.PeerNodeID] = count
			sets.addRule(rule, *src, *dst)
		}
		return nil
	}
	var in, out directionSets
	if err := compile(view.Policy.Inbound, false, &in); err != nil {
		return err
	}
	if err := compile(view.Policy.Outbound, true, &out); err != nil {
		return err
	}
	if err := p.compileRoutes(view, self, peers, local.AdvertisedRoutes, outboundEcho); err != nil {
		return err
	}
	if err := p.compileExits(view.Policy, self, peers, local, outboundEcho); err != nil {
		return err
	}
	for _, peer := range view.Peers {
		count, covered := outboundEcho[peer.NodeID]
		if !covered || peer.MayInitiateEcho != (count == 2) {
			return ErrInvalidView
		}
	}
	p.GrantIn4, p.GrantIn6, p.GrantOut4, p.GrantOut6 = in.echo4, in.echo6, out.echo4, out.echo6
	p.TCPIn4, p.TCPIn6, p.TCPOut4, p.TCPOut6 = in.tcp4, in.tcp6, out.tcp4, out.tcp6
	p.UDPIn4, p.UDPIn6, p.UDPOut4, p.UDPOut6 = in.udp4, in.udp6, out.udp4, out.udp6
	return nil
}

func (r PolicyRule) validPorts() bool {
	switch r.Protocol {
	case RuleEcho:
		return len(r.Ports) == 0
	case RuleTCP, RuleUDP:
		if len(r.Ports) == 0 || len(r.Ports) > controlproto.MaxPortRangesPerRule {
			return false
		}
	default:
		return false
	}
	for i, ports := range r.Ports {
		if ports.From == 0 || ports.From > ports.To || i > 0 && int(ports.From) <= int(r.Ports[i-1].To)+1 {
			return false
		}
	}
	return true
}

func (s *directionSets) addRule(rule PolicyRule, src, dst netip.Addr) {
	if rule.IPv6 {
		switch rule.Protocol {
		case RuleEcho:
			s.echo6 = append(s.echo6, AddressPair6{src, dst})
		case RuleTCP:
			s.tcp6 = appendServices(s.tcp6, src, dst, rule.Ports)
		case RuleUDP:
			s.udp6 = appendServices(s.udp6, src, dst, rule.Ports)
		}
		return
	}
	switch rule.Protocol {
	case RuleEcho:
		s.echo4 = append(s.echo4, AddressPair4{src, dst})
	case RuleTCP:
		s.tcp4 = appendServices(s.tcp4, src, dst, rule.Ports)
	case RuleUDP:
		s.udp4 = appendServices(s.udp4, src, dst, rule.Ports)
	}
}

func appendServices(set []ServicePermission, src, dst netip.Addr, ports []PortRange) []ServicePermission {
	for _, interval := range ports {
		set = append(set, ServicePermission{src, dst, interval})
	}
	return set
}

func cloneRules(rules []PolicyRule) []PolicyRule {
	copyRules := slices.Clone(rules)
	for i := range copyRules {
		copyRules[i].Ports = slices.Clone(rules[i].Ports)
	}
	return copyRules
}
