package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/ping"
)

type fakeRuntime struct {
	upCalls   int
	url       string
	network   string
	key       string
	downCalls int
	err       error
	cancel    context.CancelFunc
}

// echoIf returns the address as a permission to ping it.
func echoIf(granted bool, addr string) []netip.Addr {
	if !granted {
		return nil
	}
	return []netip.Addr{netip.MustParseAddr(addr)}
}

func (f *fakeRuntime) Up(_ context.Context, url, network, key string) error {
	f.upCalls++
	f.url, f.network, f.key = url, network, key
	if f.cancel != nil {
		f.cancel()
	}
	return f.err
}
func (f *fakeRuntime) Down(context.Context) error { f.downCalls++; return f.err }

type fakeStatus struct {
	value Status
	err   error
}

func (f fakeStatus) Status(context.Context) (Status, error) { return f.value, f.err }

type fakePeers struct {
	peer  Peer
	found bool
	err   error
}

func (f fakePeers) ResolvePeer(context.Context, string) (Peer, bool, error) {
	return f.peer, f.found, f.err
}

type fakePinger struct {
	calls   int
	addr    netip.Addr
	family  ping.Family
	count   uint32
	timeout time.Duration
	results []ping.Result
	err     error
}

func (f *fakePinger) Probe(_ context.Context, addr netip.Addr, family ping.Family, count uint32, timeout time.Duration) ([]ping.Result, error) {
	f.calls++
	f.addr, f.family, f.count, f.timeout = addr, family, count, timeout
	return f.results, f.err
}

func request(method string, payload any) localapi.Request {
	b, _ := json.Marshal(payload)
	return localapi.Request{Version: localapi.ProtocolVersion, Method: method, Payload: b}
}

func payload(t *testing.T, resp localapi.Response) map[string]any {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(resp.Payload, &got); err != nil {
		t.Fatalf("decode response payload: %v", err)
	}
	return got
}

func TestAB21_UpPassesTransientCredentialWithoutReturningIt(t *testing.T) {
	const secret = "one-time-enrollment-secret"
	runtime := &fakeRuntime{}
	h, err := New(Dependencies{Runtime: runtime})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{ControllerURL: "https://controller.example", PreauthKey: secret}))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || runtime.upCalls != 1 || runtime.key != secret {
		t.Fatalf("up was not forwarded: response=%+v calls=%d", resp, runtime.upCalls)
	}
	b, _ := json.Marshal(resp)
	if strings.Contains(string(b), secret) {
		t.Fatal("response disclosed enrollment credential")
	}
}

func TestAB12_StatusOnlyReturnsSanitizedVisibleState(t *testing.T) {
	status := Status{State: "up", ControllerConnected: true, NodeID: "node", NetworkID: "network", Addresses: []string{"100.64.0.1/32"}, GateOpen: true, LeaseExpires: 1700000000, Peers: []StatusPeer{{NodeID: "peer", Addresses: []string{"100.64.0.2/32"}, LastHandshake: 0}}}
	h, err := New(Dependencies{Status: fakeStatus{value: status}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("status", struct{}{}))
	if err != nil {
		t.Fatal(err)
	}
	got := payload(t, resp)
	for _, key := range []string{"state", "controllerConnected", "nodeID", "networkID", "addresses", "gateOpen", "leaseExpires", "peers"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing ADR-099 field %q in %v", key, got)
		}
	}
	if _, old := got["node_id"]; old {
		t.Fatal("status uses legacy field names")
	}
}

func TestADR143_StatusPreservesAbandoningState(t *testing.T) {
	h, err := New(Dependencies{Status: fakeStatus{value: Status{State: "abandoning", Abandoning: true}}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("status", struct{}{}))
	if err != nil {
		t.Fatal(err)
	}
	got := payload(t, resp)
	if got["state"] != "abandoning" || got["abandoning"] != true {
		t.Fatalf("status=%v, want abandoning state and flag", got)
	}
}

func TestAB12_PingRequiresOpenGateAndExplicitEchoGrant(t *testing.T) {
	p := &fakePinger{results: []ping.Result{{Status: ping.StatusOK, RTT: 250 * time.Microsecond}, {Status: ping.StatusTimeout}}}
	peer := Peer{NodeID: "peer", Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::9")}, EchoAddresses: []netip.Addr{netip.MustParseAddr("2001:db8::9")}, Active: true}
	h, err := New(Dependencies{Status: fakeStatus{value: Status{GateOpen: true}}, Peers: fakePeers{peer: peer, found: true}, Pinger: p})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("ping", map[string]any{"target": "peer", "family": "ipv6", "count": 2, "timeout_ms": 300}))
	if err != nil {
		t.Fatal(err)
	}
	got := payload(t, resp)
	if p.calls != 1 || p.addr.String() != "2001:db8::9" || p.family != ping.IPv6 || p.count != 2 || p.timeout != 300*time.Millisecond {
		t.Fatalf("wrong authorized probe: %+v", p)
	}
	if got["transmitted"] != float64(2) || got["received"] != float64(1) || got["rttMinMs"] != float64(0.25) {
		t.Fatalf("wrong aggregate: %v", got)
	}
}

func TestAB11PingChecksSelectedFamily(t *testing.T) {
	v4, v6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")
	for _, tc := range []struct {
		family          string
		addresses, echo []netip.Addr
		code            string
	}{
		{"ipv4", []netip.Addr{v4, v6}, []netip.Addr{v4}, ""},
		{"ipv6", []netip.Addr{v4, v6}, []netip.Addr{v6}, ""},
		{"ipv4", []netip.Addr{v4, v6}, []netip.Addr{v6}, "POLICY_DENIED"},
		{"ipv6", []netip.Addr{v4, v6}, []netip.Addr{v4}, "POLICY_DENIED"},
		{"ipv4", []netip.Addr{v6}, nil, "PEER_NOT_FOUND"},
		{"ipv6", []netip.Addr{v4}, nil, "PEER_NOT_FOUND"},
	} {
		t.Run(tc.family+"/"+tc.code, func(t *testing.T) {
			peer := Peer{Active: true, Addresses: tc.addresses, EchoAddresses: tc.echo}
			p := &fakePinger{results: []ping.Result{{Status: ping.StatusOK}}}
			h, err := New(Dependencies{Status: fakeStatus{value: Status{GateOpen: true}}, Peers: fakePeers{peer: peer, found: true}, Pinger: p})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(t.Context(), request("ping", localapi.PingRequest{Target: "peer", Family: tc.family, Count: 1}))
			if err != nil {
				t.Fatal(err)
			}
			if tc.code == "" {
				if !resp.OK || p.calls != 1 || p.addr != tc.echo[0] {
					t.Fatal("wrong probe target")
				}
			} else if resp.OK || resp.Error == nil || resp.Error.Code != tc.code || p.calls != 0 {
				t.Fatal("wrong denial or unauthorized probe")
			}
		})
	}
}

func TestAB12_PingDeniedWhenGateClosedOrNoInitiationGrant(t *testing.T) {
	for _, tc := range []struct {
		name  string
		gate  bool
		grant bool
	}{{"closed", false, true}, {"no-grant", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePinger{}
			h, err := New(Dependencies{Status: fakeStatus{value: Status{GateOpen: tc.gate}}, Peers: fakePeers{peer: Peer{NodeID: "peer", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.9")}, Active: true, EchoAddresses: echoIf(tc.grant, "192.0.2.9")}, found: true}, Pinger: p})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), request("ping", map[string]any{"target": "peer"}))
			if err != nil {
				t.Fatal(err)
			}
			if resp.OK || p.calls != 0 {
				t.Fatalf("unauthorized ping reached probe: response=%+v calls=%d", resp, p.calls)
			}
		})
	}
}

func TestDownIsIdempotentlyDelegated(t *testing.T) {
	r := &fakeRuntime{}
	h, err := New(Dependencies{Runtime: r})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		resp, err := h.Handle(context.Background(), request("down", struct{}{}))
		if err != nil || !resp.OK {
			t.Fatalf("down failed: %+v %v", resp, err)
		}
	}
	if r.downCalls != 2 {
		t.Fatalf("down calls=%d", r.downCalls)
	}
}

func TestStatusFailureDoesNotReturnPartialData(t *testing.T) {
	h, err := New(Dependencies{Status: fakeStatus{err: errors.New("sensitive error")}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("status", struct{}{}))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(resp)
	if resp.OK || strings.Contains(string(b), "sensitive error") {
		t.Fatalf("unsafe status failure: %s", b)
	}
}

func TestLocalProtocolCompatibilityAndVersioning(t *testing.T) {
	rt := &fakeRuntime{}
	h, err := New(Dependencies{
		Runtime: rt,
		Status:  fakeStatus{value: Status{State: "down", Addresses: []string{}, Peers: []StatusPeer{}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// A handler without a checker must fail closed, not panic.
	resp, err := h.Handle(context.Background(), localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "netcheck",
		Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Version != localapi.ProtocolVersion || resp.Error == nil || resp.Error.Code != "INTERNAL" {
		t.Fatalf("netcheck response = %+v, want INTERNAL at v%d", resp, localapi.ProtocolVersion)
	}

	for _, req := range []localapi.Request{
		{Version: 0, Method: "status", Payload: json.RawMessage(`{}`)},
		{Version: localapi.ProtocolVersion + 1, Method: "status", Payload: json.RawMessage(`{}`)},
		{Version: localapi.ProtocolVersion, Method: "future_rpc", Payload: json.RawMessage(`{}`)},
	} {
		resp, err := h.Handle(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.Version != localapi.ProtocolVersion || resp.Error == nil || resp.Error.Code != "INVALID_ARGUMENT" {
			t.Fatalf("req %+v response = %+v, want INVALID_ARGUMENT", req, resp)
		}
	}

	// ADR-113/117/143: older v1 clients omit optional up fields and expect the original status shape.
	upResp, err := h.Handle(context.Background(), localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "up",
		Payload: json.RawMessage(`{"preauth_key":"synthetic-v1-key"}`),
	})
	if err != nil || !upResp.OK || upResp.Version != localapi.ProtocolVersion || rt.upCalls != 1 {
		t.Fatalf("minimal v1 up failed: resp=%+v err=%v calls=%d", upResp, err, rt.upCalls)
	}
	statusResp, err := h.Handle(context.Background(), request("status", struct{}{}))
	if err != nil || !statusResp.OK {
		t.Fatalf("status failed: resp=%+v err=%v", statusResp, err)
	}
	if _, hasAbandoning := payload(t, statusResp)["abandoning"]; hasAbandoning {
		t.Fatal("abandoning field must be omitted outside abandonment for v1 compatibility")
	}
}
