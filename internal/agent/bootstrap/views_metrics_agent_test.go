//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/agentmetrics"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
	"golang.zx2c4.com/wireguard/conn"
)

type metricsRuntime struct{ agentruntime.RuntimeStatus }

func (r metricsRuntime) Snapshot() agentruntime.RuntimeStatus { return r.RuntimeStatus }

type metricsDataplane struct {
	hostDataplane
	pathDataplane
}

func (metricsDataplane) PeerHandshakes(context.Context) (wg.Handshakes, error) { return nil, nil }

func TestMetricsSnapshotHasOnlyAggregateFields(t *testing.T) {
	typ := reflect.TypeFor[agentmetrics.Snapshot]()
	if typ.NumField() != 5 {
		t.Fatal("metrics snapshot gained fields")
	}
	for i := range typ.NumField() {
		f := typ.Field(i)
		want := reflect.TypeFor[int]()
		if f.Name == "Connected" || f.Name == "GateOpen" {
			want = reflect.TypeFor[bool]()
		}
		if f.Type != want {
			t.Fatal("metrics snapshot can carry identity data")
		}
	}
}

func TestAB21MetricsAggregateMarkedStatus(t *testing.T) {
	var logs bytes.Buffer
	e := NewEventLogger(&logs)
	marks := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "100.64.0.17", "fd12:3456:789a::17", "198.51.100.17:51820", "marked-peer.invalid", "zhpa_" + strings.Repeat("A", 43), "SYNTHETIC_API_TOKEN", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("K", 32)))}
	status := lifecycle.Status{State: "connected", ControllerConnected: true, GateOpen: true, NodeID: marks[0], NetworkID: marks[1], Addresses: marks[2:4], DNSBaseDomain: marks[5], ExitSelected: marks[0], ExitDNS: marks[2:4]}
	for _, path := range []string{localapi.PathDirect, localapi.PathRelay, localapi.PathNone, "", marks[8]} {
		status.Peers = append(status.Peers, lifecycle.StatusPeer{NodeID: marks[0], Addresses: marks[2:5], Path: path})
	}
	e.Apply(nil)
	e.Apply(errors.New(strings.Join(marks, " ")))
	text := string(e.metrics.Text(metricsSnapshot(status)))
	payload, err := json.Marshal(localapi.MetricsResult{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	response, err := localapi.EncodeResponse(localapi.Response{OK: true, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	values := metricValues(t, text)
	for name, want := range map[string]float64{"zedhub_agent_control_connected": 1, "zedhub_agent_gate_open": 1, `zedhub_agent_peers{reason="direct"}`: 1, `zedhub_agent_peers{reason="relay"}`: 1, `zedhub_agent_peers{reason="none"}`: 3} {
		if values[name] != want {
			t.Fatalf("wrong aggregate %s", name)
		}
	}
	for _, mark := range marks {
		if strings.Contains(string(response)+logs.String(), mark) {
			t.Fatal("AB-21: telemetry contains a marked value")
		}
	}
	for _, pattern := range []string{`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`, `(?:[0-9]{1,3}\.){3}[0-9]{1,3}`, `(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:]+`, `[A-Za-z0-9+/]{43}=`} {
		if regexp.MustCompile(pattern).Match(response) {
			t.Fatal("AB-21: metrics match an identity, address or key pattern")
		}
	}
}

func TestLocalMetricsWhileDownAndCanceled(t *testing.T) {
	e := NewEventLogger(io.Discard)
	e.Apply(nil)
	v := &localViews{slot: &sessionSlot{}, metrics: e.metrics, exits: &exitService{}}
	text, err := v.Metrics(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range metricValues(t, text) {
		if strings.HasPrefix(name, "zedhub_agent_") && !strings.HasPrefix(name, "zedhub_agent_events_total") && value != 0 {
			t.Fatal("down metrics retained overlay state")
		}
	}
	if metricValues(t, text)[`zedhub_agent_events_total{outcome="success"}`] != 1 {
		t.Fatal("down lost process event count")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if text, err := v.Metrics(ctx); err != context.Canceled || text != "" {
		t.Fatal("canceled metrics returned data")
	}
}

func TestLocalMetricsUseStatusControlAndPaths(t *testing.T) {
	views, _ := publishedViews(t)
	view, _ := views.Installed()
	view.Peers = []agentnetmap.AuthorizedPeer{{NodeID: "33333333-3333-4333-8333-333333333333", NodePublicKey: [32]byte{7}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.17")}, LeaseExpiresUnixS: view.Installation.LeaseExpiresUnixS}}
	view.Deadline = time.Now().Add(time.Minute)
	if err := views.Publish(view); err != nil {
		t.Fatal(err)
	}
	e := NewEventLogger(io.Discard)
	mux := wg.NewMuxBind(conn.NewDefaultBind())
	key := [32]byte{7}
	if _, err := mux.RegisterPeerPath(key); err != nil {
		t.Fatal(err)
	}
	v := &localViews{slot: &sessionSlot{current: &session{record: identity.Record{NodeID: "11111111-1111-4111-8111-111111111111", NetworkID: "22222222-2222-4222-8222-222222222222"}, views: views, control: &control.Client{}, dns: &dnsService{}, subnets: &subnetService{}}}, managed: metricsRuntime{agentruntime.RuntimeStatus{Running: true, ControllerConnected: true}}, metrics: e.metrics, exits: &exitService{}, dataplane: metricsDataplane{pathDataplane: pathDataplane{mux}}}
	// A disconnected control stream must win over the runtime's cached hint.
	text, err := v.Metrics(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	values := metricValues(t, text)
	if values["zedhub_agent_control_connected"] != 0 || values["zedhub_agent_gate_open"] != 1 || values[`zedhub_agent_peers{reason="none"}`] != 1 {
		t.Fatal("metrics did not use the current status sources")
	}
	for _, tc := range []struct {
		choice wg.PathChoice
		want   string
	}{
		{wg.PathChoice{Kind: wg.PathDirect, Direct: netip.MustParseAddrPort("127.0.0.1:51820")}, localapi.PathDirect},
		{wg.PathChoice{Kind: wg.PathRelay, RelayID: [wg.RelayIDSize]byte{1}}, localapi.PathRelay},
		{wg.PathChoice{Kind: wg.PathNone}, localapi.PathNone},
	} {
		if err := mux.SetPeerPath(key, tc.choice); err != nil {
			t.Fatal(err)
		}
		text, err := v.Metrics(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		values := metricValues(t, text)
		for _, path := range []string{localapi.PathDirect, localapi.PathRelay, localapi.PathNone} {
			want := 0.0
			if path == tc.want {
				want = 1
			}
			if values[`zedhub_agent_peers{reason="`+path+`"}`] != want {
				t.Fatal("metrics ignored the bind's current path")
			}
		}
	}
	views.Detach()
	text, err = v.Metrics(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	values = metricValues(t, text)
	if values["zedhub_agent_gate_open"] != 0 || values[`zedhub_agent_peers{reason="none"}`] != 0 {
		t.Fatal("metrics retained detached peers or gate")
	}
}
