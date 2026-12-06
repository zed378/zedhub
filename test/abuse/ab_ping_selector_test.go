package abuse

import (
	"context"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/adapters"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

// These sources fail if malformed input reaches the installed peer lookup
// boundary; ADR-116 names must not trigger discovery or DNS (AB-12, AB-21).
type selectorNoLookupRuntime struct{ t *testing.T }

func (s selectorNoLookupRuntime) Snapshot() agentruntime.RuntimeStatus {
	s.t.Fatal("invalid selector consulted runtime state")
	return agentruntime.RuntimeStatus{}
}

type selectorNoLookupInstalled struct{ t *testing.T }

func (s selectorNoLookupInstalled) Installed() (adapters.InstalledView, context.Context) {
	s.t.Fatal("invalid selector consulted installed peers")
	return adapters.InstalledView{}, context.Background()
}

func TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho(t *testing.T) {
	a, err := adapters.New(adapters.Config{
		NodeID:    "11111111-1111-4111-8111-111111111111",
		NetworkID: "22222222-2222-4222-8222-222222222222",
		Runtime:   selectorNoLookupRuntime{t}, Installed: selectorNoLookupInstalled{t},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{
		"peer-name", "SYNTHETIC_SECRET.example", "localhost", "", strings.Repeat("x", 257),
		"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "100.64.0.2/32", "100.64.0.2:80",
		"::ffff:100.64.0.2", "fd00::2%eth0", " 100.64.0.2", "100.64.0.2\x00",
		"0.0.0.0", "::", "127.0.0.1", "224.0.0.1",
	} {
		p, found, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || found || p.NodeID != "" || len(p.Addresses) != 0 {
			t.Fatal("invalid selector disclosed input or peer information")
		}
	}
}
