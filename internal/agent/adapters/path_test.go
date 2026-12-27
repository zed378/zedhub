package adapters_test

import (
	"testing"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/control"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
)

type pathSource map[[32]byte]string

func (s pathSource) PeerPath(key [32]byte) (string, bool) { p, ok := s[key]; return p, ok }

// P2-10 section 10: a peer without managed paths is direct only after a handshake.
func TestStatusAndLookupNameThePathOfAPeer(t *testing.T) {
	_, views, _, _, h := fixture(t)
	stamps := h.values
	for _, tc := range []struct {
		name       string
		paths      adapters.PathSource
		handshakes wg.Handshakes
		want       string
	}{
		{"relay", pathSource{{7}: "relay"}, stamps, "relay"},
		{"managed without a path", pathSource{{7}: "none"}, stamps, "none"},
		{"unmanaged with handshake", pathSource{{9}: "relay"}, stamps, "direct"},
		{"unmanaged without handshake", pathSource{}, nil, "none"},
		{"no path source", nil, stamps, "direct"},
	} {
		a, err := adapters.New(adapters.Config{NodeID: nodeID, NetworkID: networkID, Runtime: &runtimeSource{agentruntime.RuntimeStatus{Running: true}}, Control: &controlSource{control.StateConnected}, Installed: views, Handshakes: &handshakeSource{values: tc.handshakes}, Paths: tc.paths})
		if err != nil {
			t.Fatal(err)
		}
		st, err := a.Status(t.Context())
		if err != nil || len(st.Peers) != 1 || st.Peers[0].Path != tc.want {
			t.Errorf("%s: status %+v, %v, want path %s", tc.name, st.Peers, err, tc.want)
		}
		p, ok, err := a.ResolvePeer(t.Context(), peerID)
		if err != nil || !ok || p.Path != tc.want {
			t.Errorf("%s: lookup %+v %v %v, want path %s", tc.name, p, ok, err, tc.want)
		}
	}
}

func TestLookupRefusesAPeerWhenTheViewEndsMeanwhile(t *testing.T) {
	a, views, _, _, h := fixture(t)
	h.before = views.Detach
	if p, ok, err := a.ResolvePeer(t.Context(), peerID); err != nil || ok {
		t.Fatalf("lookup after the view ended: %+v %v %v", p, ok, err)
	}
}
