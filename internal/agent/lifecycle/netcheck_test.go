package lifecycle

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type checkFunc func(context.Context) (localapi.NetcheckResult, error)

func (f checkFunc) Netcheck(ctx context.Context) (localapi.NetcheckResult, error) { return f(ctx) }

// peerSequence answers each lookup with the next path, as a peer whose path changes.
type peerSequence struct {
	peer  Peer
	paths []string
}

func (s *peerSequence) ResolvePeer(context.Context, string) (Peer, bool, error) {
	if len(s.paths) == 0 {
		return Peer{}, false, nil
	}
	p := s.peer
	p.Path, s.paths = s.paths[0], s.paths[1:]
	return p, true, nil
}

func TestPingReportsThePathInUse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		paths []string
		want  string
	}{
		{"direct", []string{"direct", "direct"}, "direct"},
		{"relay", []string{"relay", "relay"}, "relay"},
		{"no path", []string{"none", "none"}, "none"},
		{"upgrade", []string{"relay", "direct"}, "mixed"},
		{"fallback", []string{"direct", "relay"}, "mixed"},
		{"path appears", []string{"none", "relay"}, "relay"},
		{"path is lost", []string{"direct", "none"}, "direct"},
		{"peer leaves the view", []string{"relay"}, "relay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peers := &peerSequence{peer: Peer{NodeID: "peer", Active: true, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, EchoAddresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}}, paths: tc.paths}
			h, err := New(Dependencies{Status: fakeStatus{value: Status{GateOpen: true}}, Peers: peers, Pinger: &fakePinger{results: []ping.Result{{Status: ping.StatusOK, RTT: time.Millisecond}}}})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(t.Context(), request("ping", localapi.PingRequest{Target: "peer", Count: 1}))
			if err != nil || !resp.OK {
				t.Fatalf("ping = %+v, %v", resp, err)
			}
			if got := payload(t, resp)["path"]; got != tc.want {
				t.Fatalf("path = %v, want %s", got, tc.want)
			}
		})
	}
}

func TestNetcheckErrorsUseLocalCodes(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name, want string
		ctx        context.Context
		err        error
	}{
		{"overlay down", "NOT_CONNECTED", t.Context(), agentruntime.ErrNotConnected},
		{"caller left", "TIMEOUT", cancelled, context.Canceled},
		{"unknown", "INTERNAL", t.Context(), errors.New("198.18.0.1 detail")},
	} {
		h, err := New(Dependencies{Netchecker: checkFunc(func(context.Context) (localapi.NetcheckResult, error) { return localapi.NetcheckResult{}, tc.err })})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(tc.ctx, request("netcheck", struct{}{}))
		if err != nil || resp.OK || resp.Error.Code != tc.want {
			t.Errorf("%s: %+v, %v, want %s", tc.name, resp, err, tc.want)
		}
	}
}
