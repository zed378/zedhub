package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/agent/discovery"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/portmap"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type netcheckSources struct {
	discovery interface {
		Check(context.Context) (discovery.Report, error)
	}
	mapping   func() (portmap.Protocol, netip.AddrPort, bool)
	home      func() (string, bool)
	homeUp    func() bool
	connected func() bool
}

// netcheck runs one STUN round and adds the state of the other parts (ADR-191).
func netcheck(ctx context.Context, s netcheckSources) (localapi.NetcheckResult, error) {
	report, err := s.discovery.Check(ctx)
	if errors.Is(err, discovery.ErrNotRunning) {
		return localapi.NetcheckResult{}, agentruntime.ErrNotConnected
	}
	if err != nil {
		return localapi.NetcheckResult{}, err
	}
	result := localapi.NetcheckResult{
		ControllerConnected: s.connected(),
		UDP:                 localapi.UDPUnknown,
		IPv4:                netcheckFamily(report.IPv4),
		IPv6:                netcheckFamily(report.IPv6),
		HomeRelayState:      localapi.RelayNone,
		Relays:              make([]localapi.NetcheckRelay, 0, len(report.Relays)),
	}
	if home, ok := s.home(); ok {
		result.HomeRelay, result.HomeRelayState = home, localapi.RelayDisconnected
		if s.homeUp() {
			result.HomeRelayState = localapi.RelayConnected
		}
	}
	for _, r := range report.Relays {
		if result.UDP != localapi.UDPReachable {
			result.UDP = localapi.UDPUnreachable
			if r.Answered {
				result.UDP = localapi.UDPReachable
			}
		}
		result.Relays = append(result.Relays, localapi.NetcheckRelay{
			RelayID:   r.RelayID,
			Home:      r.RelayID == result.HomeRelay,
			Answered:  r.Answered,
			LatencyMS: float64(r.RTT) / float64(time.Millisecond),
		})
	}
	protocol, address, active := s.mapping()
	result.PortMapping.Protocol = portmap.ProtocolNone.String()
	if active {
		result.PortMapping = localapi.NetcheckPortMapping{Active: true, Protocol: protocol.String(), Address: address.String()}
	}
	return result, nil
}

func netcheckFamily(f discovery.FamilyReport) localapi.NetcheckFamily {
	out := localapi.NetcheckFamily{Mapping: string(f.Mapping)}
	if f.Address.IsValid() {
		out.Address = f.Address.String()
	}
	return out
}
