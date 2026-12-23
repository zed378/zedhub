package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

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
func (idleDisco) RequestCallMeMaybe(context.Context, string) error       { return nil }
func (idleDisco) Hints() <-chan disco.CallMeMaybeHint                    { return nil }
func (idleDisco) CancelPeer(string)                                      {}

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

func newTestPaths(t *testing.T) (*pathService, *wg.MuxBind) {
	t.Helper()
	mux := wg.NewMuxBind(conn.NewDefaultBind())
	s, err := newPaths(pathDeps{
		networkID: "0197f000-0000-7000-a000-000000000001",
		nodeID:    "0197f000-0000-7000-9000-0000000000ff",
		dataplane: pathDataplane{mux},
		relayMaps: &lateRelayMaps{},
		signer:    refusingSigner{},
		disco:     idleDisco{},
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
	s, mux := newTestPaths(t)
	key := [wg.KeySize]byte(slices.Repeat([]byte{7}, wg.KeySize))
	view := pathView(1)
	if managed := s.prepare(view); !managed[testPeerID] {
		t.Fatalf("managed = %v", managed)
	}
	if _, err := mux.RegisterPeerPath(key); err != nil {
		t.Fatal(err)
	}
	if err := (pathApplier{stubApplier{}, s}).ApplyView(t.Context(), view); err != nil {
		t.Fatal(err)
	}
	// Without a relay the peer uses the endpoint of the administrator (ADR-169).
	if got, _ := mux.PeerPath(key); got.Kind != wg.PathDirect || got.Direct.String() != "198.18.4.2:51820" {
		t.Fatalf("path = %+v", got)
	}

	refused := errors.New("refused")
	for name, stop := range map[string]func(){
		"refused view": func() {
			if err := (pathApplier{stubApplier{refused}, s}).ApplyView(t.Context(), view); err != refused {
				t.Fatalf("err = %v", err)
			}
		},
		"integrity error": func() { (pathApplier{stubApplier{}, s}).OnIntegrityError(t.Context(), refused) },
	} {
		s.installed(view)
		stop()
		if got, _ := mux.PeerPath(key); got.Kind != wg.PathNone {
			t.Fatalf("AB-10: path = %+v after %s", got, name)
		}
	}
	if managed := s.prepare(pathView(0)); len(managed) != 0 {
		t.Fatalf("managed = %v on protocol 1.0", managed)
	}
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
		s, _ := newTestPaths(t)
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
