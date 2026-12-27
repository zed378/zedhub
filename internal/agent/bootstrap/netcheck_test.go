package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/discovery"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/portmap"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/stunclient"
)

type fakeCheck struct {
	report discovery.Report
	err    error
}

func (f fakeCheck) Check(context.Context) (discovery.Report, error) { return f.report, f.err }

func TestNetcheckCombinesTheRoundWithTheAgentState(t *testing.T) {
	mapped := netip.MustParseAddrPort("198.18.0.7:41641")
	src := netcheckSources{
		discovery: fakeCheck{report: discovery.Report{
			IPv4:   discovery.FamilyReport{Mapping: stunclient.MappingEndpointIndependent, Address: mapped},
			IPv6:   discovery.FamilyReport{Mapping: stunclient.MappingIndeterminate},
			Relays: []discovery.RelayReport{{RelayID: "a"}, {RelayID: "b", Answered: true, RTT: 1500 * time.Microsecond}},
		}},
		mapping:   func() (portmap.Protocol, netip.AddrPort, bool) { return portmap.ProtocolPCP, mapped, true },
		home:      func() (string, bool) { return "b", true },
		homeUp:    func() bool { return true },
		connected: func() bool { return true },
	}
	got, err := netcheck(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	want := localapi.NetcheckResult{
		ControllerConnected: true, UDP: "reachable",
		IPv4:      localapi.NetcheckFamily{Mapping: "endpoint-independent", Address: "198.18.0.7:41641"},
		IPv6:      localapi.NetcheckFamily{Mapping: "indeterminate"},
		HomeRelay: "b", HomeRelayState: "connected",
		Relays:      []localapi.NetcheckRelay{{RelayID: "a"}, {RelayID: "b", Home: true, Answered: true, LatencyMS: 1.5}},
		PortMapping: localapi.NetcheckPortMapping{Active: true, Protocol: "pcp", Address: "198.18.0.7:41641"},
	}
	if !reflect.DeepEqual(got, want) {
		// The type redacts itself, so compare the parts by hand when this fails.
		t.Fatalf("relays %+v, home %q %q, mapping %+v, families %+v %+v", got.Relays, got.HomeRelay, got.HomeRelayState, got.PortMapping, got.IPv4, got.IPv6)
	}

	// Blocked UDP is a result: the relay can still work over TCP.
	src.discovery = fakeCheck{report: discovery.Report{Relays: []discovery.RelayReport{{RelayID: "b"}}}}
	if got, err = netcheck(t.Context(), src); err != nil || got.UDP != "unreachable" || got.HomeRelayState != "connected" {
		t.Fatalf("blocked UDP: %q %q %v", got.UDP, got.HomeRelayState, err)
	}

	src.discovery, src.home, src.mapping = fakeCheck{}, func() (string, bool) { return "", false }, (&portMapping{}).current
	if got, err = netcheck(t.Context(), src); err != nil || got.UDP != "unknown" || got.HomeRelayState != "none" || got.Relays == nil || got.PortMapping.Protocol != "none" || got.PortMapping.Active {
		t.Fatalf("no relay: %q %q %+v %v", got.UDP, got.HomeRelayState, got.PortMapping, err)
	}

	src.discovery = fakeCheck{err: discovery.ErrNotRunning}
	if _, err = netcheck(t.Context(), src); !errors.Is(err, agentruntime.ErrNotConnected) {
		t.Fatalf("overlay down: %v", err)
	}
}
