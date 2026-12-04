package adapters_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
)

const nodeID = "11111111-1111-4111-8111-111111111111"
const networkID = "22222222-2222-4222-8222-222222222222"
const peerID = "33333333-3333-4333-8333-333333333333"

type runtimeSource struct{ state agentruntime.RuntimeStatus }

func (s *runtimeSource) Snapshot() agentruntime.RuntimeStatus { return s.state }

type controlSource struct{ state control.ClientState }

func (s *controlSource) Status() control.ClientStatus { return control.ClientStatus{State: s.state} }

type handshakeSource struct {
	values wg.Handshakes
	before func()
	err    error
}

func (s *handshakeSource) PeerHandshakes(context.Context) (wg.Handshakes, error) {
	if s.before != nil {
		s.before()
	}
	return s.values, s.err
}

func installed() adapters.InstalledView {
	return adapters.InstalledView{
		Deadline:     time.Now().Add(time.Hour),
		Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 2, ActivePolicyRevision: 3, OwnAddresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}, LeaseExpiresUnixS: 2000000000},
		Netmap:       netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 2, PolicyRevision: 3, LeaseExpiresUnixS: 2000000000},
		Peers:        []netmap.AuthorizedPeer{{NodeID: peerID, NodePublicKey: [32]byte{7}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")}, MayInitiateEcho: true, LeaseExpiresUnixS: 2000000000}},
	}
}

func fixture(t *testing.T) (*adapters.Adapter, *adapters.Views, *runtimeSource, *controlSource, *handshakeSource) {
	t.Helper()
	views, err := adapters.NewViews(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := &runtimeSource{agentruntime.RuntimeStatus{Running: true}}
	c := &controlSource{control.StateConnected}
	h := &handshakeSource{values: wg.Handshakes{[32]byte{7}: time.Unix(1700000000, 0), [32]byte{9}: time.Unix(1700000001, 0)}}
	a, err := adapters.New(adapters.Config{NodeID: nodeID, NetworkID: networkID, Runtime: r, Control: c, Installed: views, Handshakes: h})
	if err != nil {
		t.Fatal(err)
	}
	if err := views.Publish(installed()); err != nil {
		t.Fatal(err)
	}
	return a, views, r, c, h
}

func TestStatusJoinsOnlyInstalledPeersAndCopies(t *testing.T) {
	a, views, _, c, h := fixture(t)
	c.state = control.StateBackoff
	st, err := a.Status(t.Context())
	if err != nil || !st.GateOpen || st.ControllerConnected || st.State != "offline-lease" || len(st.Addresses) != 1 || st.Addresses[0] != "100.64.0.1/32" || len(st.Peers) != 1 || st.Peers[0].NodeID != peerID || st.Peers[0].LastHandshake != 1700000000 {
		t.Fatalf("status: %+v, %v", st, err)
	}
	st.Peers[0].Addresses[0] = "192.0.2.1"
	peer, ok, err := a.ResolvePeer(t.Context(), "100.64.0.2")
	if err != nil || !ok || peer.NodeID != peerID {
		t.Fatalf("peer: %+v, %v, %v", peer, ok, err)
	}
	peer.Addresses[0] = netip.MustParseAddr("192.0.2.1")
	st, err = a.Status(t.Context())
	if err != nil || st.Peers[0].Addresses[0] != "100.64.0.2" {
		t.Fatalf("aliased status: %+v, %v", st, err)
	}
	h.values = nil
	st, err = a.Status(t.Context())
	if err != nil || st.Peers[0].LastHandshake != 0 {
		t.Fatalf("missing handshake: %+v, %v", st, err)
	}
	h.before = views.Detach
	st, err = a.Status(t.Context())
	if err != nil || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("stale handshake join: %+v, %v", st, err)
	}
}

func TestDirectorySelectorsAndExplicitPermission(t *testing.T) {
	a, views, _, _, _ := fixture(t)
	for _, selector := range []string{peerID, "100.64.0.2", "fd00::2"} {
		p, ok, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || !ok || !p.Active || !p.MayInitiateEcho {
			t.Fatalf("selector %q: %+v, %v, %v", selector, p, ok, err)
		}
	}
	for _, selector := range []string{"peer-name", nodeID, "192.0.2.1", "100.64.0.2/32", "::ffff:100.64.0.2", "fd00::2%eth0", ""} {
		_, ok, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || ok {
			t.Fatalf("unexpected selector %q: %v, %v", selector, ok, err)
		}
	}
	v := installed()
	v.Peers[0].MayInitiateEcho = false
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	p, ok, err := a.ResolvePeer(t.Context(), peerID)
	if err != nil || !ok || p.MayInitiateEcho {
		t.Fatalf("reciprocal view: %+v, %v, %v", p, ok, err)
	}
	if _, err := a.ProbeContext(t.Context(), v.Peers[0].Addresses[0]); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatalf("reverse grant: %v", err)
	}
}

func TestProbeValidityAndInvalidation(t *testing.T) {
	for _, event := range []string{"replace", "down", "detach", "reject"} {
		t.Run(event, func(t *testing.T) {
			a, views, _, c, _ := fixture(t)
			request, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			probe, err := a.ProbeContext(request, netip.MustParseAddr("100.64.0.2"))
			if err != nil {
				t.Fatal(err)
			}
			deadline, ok := probe.Deadline()
			requested, _ := request.Deadline()
			if !ok || deadline.After(requested) {
				t.Fatal("probe outlives request")
			}
			c.state = control.StateDisconnected
			if probe.Err() != nil {
				t.Fatal("controller outage canceled valid authority")
			}
			switch event {
			case "replace":
				if err := views.Publish(installed()); err != nil {
					t.Fatal(err)
				}
			case "down":
				views.CancelProbes()
			case "detach":
				views.Detach()
			case "reject":
				v := installed()
				v.Installation.GateOpen = false
				if views.Publish(v) == nil {
					t.Fatal("closed view published")
				}
			}
			select {
			case <-probe.Done():
			case <-time.After(time.Second):
				t.Fatal("probe survived invalidation")
			}
		})
	}
}

func TestLeaseAndKeyCutoffBoundProbe(t *testing.T) {
	a, views, _, _, _ := fixture(t)
	v := installed()
	v.Deadline = time.Now().Add(500 * time.Millisecond)
	if err := views.Publish(v); err != nil {
		t.Fatal(err)
	}
	probe, err := a.ProbeContext(t.Context(), netip.MustParseAddr("fd00::2"))
	if err != nil {
		t.Fatal(err)
	}
	d, ok := probe.Deadline()
	if !ok || !d.Equal(v.Deadline) {
		t.Fatal("deadline not effective installed cutoff")
	}
	select {
	case <-probe.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("probe outlived cutoff")
	}
	st, err := a.Status(t.Context())
	if err != nil || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("expired status: %+v, %v", st, err)
	}
	if _, err := a.ProbeContext(t.Context(), netip.MustParseAddr("fd00::2")); !errors.Is(err, ping.ErrProbeUnauthorized) {
		t.Fatal(err)
	}
}

func FuzzResolvePeerSelector(f *testing.F) {
	for _, seed := range []string{peerID, "100.64.0.2", "fd00::2", "fd00::2%eth0", "peer-name", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, selector string) {
		a, _, _, _, _ := fixture(t)
		peer, found, err := a.ResolvePeer(t.Context(), selector)
		if err != nil {
			t.Fatal(err)
		}
		if found && (peer.NodeID != peerID || selector != peerID && selector != "100.64.0.2" && selector != "fd00::2" && !selectorMatches(selector)) {
			t.Fatal("selector disclosed unexpected peer")
		}
	})
}

func selectorMatches(selector string) bool {
	addr, err := netip.ParseAddr(selector)
	return err == nil && (addr == netip.MustParseAddr("100.64.0.2") || addr == netip.MustParseAddr("fd00::2"))
}

func TestBadPublicationClearsPreviousAuthority(t *testing.T) {
	for _, mutation := range []func(*adapters.InstalledView){
		func(v *adapters.InstalledView) { v.Installation.ActiveSeq++ },
		func(v *adapters.InstalledView) { v.Installation.IsolationFailed = true },
		func(v *adapters.InstalledView) { v.Netmap.LeaseExpired = true },
		func(v *adapters.InstalledView) { v.Deadline = time.Time{} },
		func(v *adapters.InstalledView) { v.Peers = append(v.Peers, v.Peers[0]) },
	} {
		a, views, _, _, _ := fixture(t)
		v := installed()
		mutation(&v)
		if views.Publish(v) == nil {
			t.Fatal("invalid publication accepted")
		}
		if _, ok, err := a.ResolvePeer(t.Context(), peerID); ok || err != nil {
			t.Fatalf("old peer survived: %v, %v", ok, err)
		}
	}
}

func TestSanitizedDependencyFailureAndDown(t *testing.T) {
	a, _, r, _, h := fixture(t)
	h.err = errors.New("private dependency detail")
	if _, err := a.Status(t.Context()); err == nil || err.Error() == h.err.Error() {
		t.Fatalf("raw diagnostic error: %v", err)
	}
	r.state = agentruntime.RuntimeStatus{}
	st, err := a.Status(t.Context())
	if err != nil || st.State != "down" || st.GateOpen || len(st.Peers) != 0 {
		t.Fatalf("down: %+v, %v", st, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := a.ResolvePeer(ctx, peerID); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}
