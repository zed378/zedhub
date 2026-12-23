package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
	"github.com/zed378/zedhub/internal/agent/disco"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/relayproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	testRelayID = "0197f000-0000-7000-8000-00000000000a"
	testPeerID  = "0197f000-0000-7000-9000-000000000001"
)

// pathDataplane is a data plane that can switch paths.
type pathDataplane struct{ mux *wg.MuxBind }

func (d pathDataplane) MuxBind() *wg.MuxBind    { return d.mux }
func (d pathDataplane) SupportsPeerPaths() bool { return true }

type idleDisco struct{}

func (idleDisco) SendPing(context.Context, string, netip.AddrPort) error { return nil }
func (idleDisco) Confirmations() <-chan disco.PathConfirmation           { return nil }
func (idleDisco) PingSources() <-chan disco.PingSource                   { return nil }
func (idleDisco) RequestCallMeMaybe(context.Context, string) error       { return nil }
func (idleDisco) Hints() <-chan disco.CallMeMaybeHint                    { return nil }
func (idleDisco) CancelPeer(string)                                      {}

// answeringDisco confirms every probed path.
type answeringDisco struct {
	idleDisco
	confirmed chan disco.PathConfirmation
}

func (d answeringDisco) SendPing(_ context.Context, peer string, remote netip.AddrPort) error {
	time.Sleep(time.Millisecond) // the round trip
	d.confirmed <- disco.PathConfirmation{PeerNodeID: peer, Remote: remote, RTT: time.Millisecond, ConfirmedAt: time.Now()}
	return nil
}

func (d answeringDisco) Confirmations() <-chan disco.PathConfirmation { return d.confirmed }

type refusingSigner struct{}

func (refusingSigner) SignRelayProof(relayproto.ProofTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return [relayproto.SignatureSize]byte{}, errors.New("no key in this test")
}

type noCandidates struct{}

func (noCandidates) Snapshot() candidate.Snapshot { return candidate.Snapshot{} }
func (noCandidates) Changes() <-chan struct{}     { return nil }

type pathEvents struct {
	mu   sync.Mutex
	seen []string
}

func (e *pathEvents) Disco(event, reason string, _ bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen = append(e.seen, event+"/"+reason)
}

func newTestPaths(t *testing.T, d disco.Prober) (*pathService, *wg.MuxBind) {
	t.Helper()
	mux := wg.NewMuxBind(conn.NewDefaultBind())
	s, err := newPaths(pathDeps{
		networkID: "0197f000-0000-7000-a000-000000000001",
		nodeID:    "0197f000-0000-7000-9000-0000000000ff",
		dataplane: pathDataplane{mux},
		relayMaps: &lateRelayMaps{},
		signer:    refusingSigner{},
		disco:     d,
		events:    &pathEvents{},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.discovery = noCandidates{}
	return s, mux
}

func pathView(minor uint32) agentnetmap.CandidateView {
	return agentnetmap.CandidateView{ProtocolMinor: minor, EffectiveView: &controlv1.NetmapSnapshot{
		Self:     &controlv1.SelfNode{Addresses: []string{"100.64.0.1/32", "fd12:3456:789a::1/128"}},
		RelayMap: &controlv1.RelayMap{Relays: []*controlv1.RelayEntry{{RelayId: testRelayID}}},
		Peers: []*controlv1.PeerView{{
			NodeId: testPeerID, NodePublicKey: slices.Repeat([]byte{7}, wg.KeySize), HomeRelayId: testRelayID,
			AllowedIps: []string{"100.64.0.2/32"}, Endpoints: []string{"198.18.4.2:51820"},
			Candidates: []string{"198.18.4.3:51820"}, DiscoPublicKey: slices.Repeat([]byte{9}, 32),
		}},
	}}
}

func TestPathApplierFollowsInstalledViews(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, mux := newTestPaths(t, answeringDisco{confirmed: make(chan disco.PathConfirmation, 64)})
		key := [wg.KeySize]byte(slices.Repeat([]byte{7}, wg.KeySize))
		view := pathView(1)
		if managed := s.prepare(view); !managed[testPeerID] {
			t.Fatalf("managed = %v", managed)
		}
		if _, err := mux.RegisterPeerPath(key); err != nil {
			t.Fatal(err)
		}
		kind := func() wg.PathKind {
			choice, _ := mux.PeerPath(key)
			return choice.Kind
		}
		apply := func() {
			t.Helper()
			if err := (pathApplier{stubApplier{}, s}).ApplyView(t.Context(), view); err != nil {
				t.Fatal(err)
			}
		}
		apply()
		// The endpoint of the administrator needs a confirmation too (ADR-185).
		if kind() != wg.PathNone {
			t.Fatal("path chosen before a probe confirmed it")
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		refused := errors.New("refused")
		for _, stop := range []func(){
			func() {
				if err := (pathApplier{stubApplier{refused}, s}).ApplyView(t.Context(), view); err != refused {
					t.Fatalf("err = %v", err)
				}
			},
			func() { (pathApplier{stubApplier{}, s}).OnIntegrityError(t.Context(), refused) },
		} {
			apply()
			time.Sleep(8 * time.Second) // longer than the trial of a new path
			synctest.Wait()
			if kind() != wg.PathDirect {
				t.Fatal("confirmed direct path is not used")
			}
			stop()
			if kind() != wg.PathNone {
				t.Fatal("AB-10: path kept after the view was lost")
			}
			time.Sleep(8 * time.Second)
			synctest.Wait()
			if kind() != wg.PathNone {
				t.Fatal("AB-10: path came back without a view")
			}
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v", err)
		}
		if managed := s.prepare(pathView(0)); len(managed) != 0 {
			t.Fatalf("managed = %v on protocol 1.0", managed)
		}
	})
}

func TestProbeInputsAndOverlayExclusions(t *testing.T) {
	in := probeInputs(pathView(1))
	if len(in) != 1 || !in[0].HasDiscoKey || in[0].AdminEndpoint != "198.18.4.2:51820" || !slices.Equal(in[0].Candidates, []string{"198.18.4.3:51820"}) {
		t.Fatalf("inputs = %d", len(in))
	}
	if got := probeInputs(pathView(0)); got != nil {
		t.Fatal("a 1.0 view must start no probe")
	}
	want := []string{"100.64.0.1/32", "fd12:3456:789a::1/128", "fd12:3456:789a::/48", "100.64.0.2/32"}
	got := overlayExclusions(pathView(1).EffectiveView)
	if len(got) != len(want) {
		t.Fatalf("got %d prefixes, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != netip.MustParsePrefix(want[i]) {
			t.Fatalf("prefix %d is wrong", i)
		}
	}
}

// AB-10: without a control session nothing is sent, and Run joins all parts.
func TestAB10_PathServiceStopsWithTheSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newTestPaths(t, idleDisco{})
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		s.installed(pathView(1))
		s.onStream(true)
		synctest.Wait()
		s.onStream(false)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v", err)
		}
	})
}
