package abuse

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/netmap"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

// These sources fail if malformed input reaches the installed peer lookup
// boundary; names must not trigger discovery or DNS (AB-12, AB-21).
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

func TestAB12_AB21_PingSelectorRefusesMalformedInputWithoutLookup(t *testing.T) {
	a, err := adapters.New(adapters.Config{
		NodeID:    "11111111-1111-4111-8111-111111111111",
		NetworkID: "22222222-2222-4222-8222-222222222222",
		Runtime:   selectorNoLookupRuntime{t}, Installed: selectorNoLookupInstalled{t},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{
		"SYNTHETIC_SECRET.example", "", ".", "peer..example", "-peer", strings.Repeat("x", 64), strings.Repeat("x", 257),
		"100.64.0.2/32", "100.64.0.2:80",
		"::ffff:100.64.0.2", "fd00::2%eth0", " 100.64.0.2", "100.64.0.2\x00",
		"0.0.0.0", "::", "127.0.0.1", "224.0.0.1",
	} {
		p, found, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || found || p.NodeID != "" || len(p.Addresses) != 0 {
			t.Fatal("invalid selector disclosed input or peer information")
		}
	}
}

// A name finds only an installed peer. A peer that the policy hides and a name
// that nobody has give the same answer (ADR-209).
func TestAB12_PingNameFindsInstalledPeersOnly(t *testing.T) {
	views, err := adapters.NewViews(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const peerID = "33333333-3333-4333-8333-333333333333"
	publish := func(domain string) {
		t.Helper()
		err := views.Publish(adapters.InstalledView{
			Deadline:     time.Now().Add(time.Minute),
			Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 1, ActivePolicyRevision: 1, LeaseExpiresUnixS: 2000000000},
			Netmap:       netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseExpiresUnixS: 2000000000},
			Peers:        []netmap.AuthorizedPeer{{NodeID: peerID, Name: "db", NodePublicKey: [32]byte{1}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, LeaseExpiresUnixS: 2000000000}},
			DNSDomain:    domain,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	a, err := adapters.New(adapters.Config{NodeID: "11111111-1111-4111-8111-111111111111", NetworkID: "22222222-2222-4222-8222-222222222222", Runtime: selectorRuntime{}, Installed: views})
	if err != nil {
		t.Fatal(err)
	}
	check := func(selector string, want bool) {
		t.Helper()
		p, found, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || found != want || found != (p.NodeID == peerID) {
			t.Fatalf("%q: found=%v err=%v, want %v", selector, found, err, want)
		}
	}
	publish("team.zedhub.internal")
	for selector, want := range map[string]bool{
		"db": true, "DB": true, "db.team.zedhub.internal": true, "db.team.zedhub.internal.": true,
		"hidden": false, "localhost": false, "db.team": false, "db.other.zedhub.internal": false,
		"team.zedhub.internal": false, "33333333-3333-4333-8333-333333333334": false,
		"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA": false,
	} {
		check(selector, want)
	}
	publish("")
	check("db", true)
	check("db.team.zedhub.internal", false)
	views.Detach()
	check("db", false)
}

type selectorRuntime struct{}

func (selectorRuntime) Snapshot() agentruntime.RuntimeStatus {
	return agentruntime.RuntimeStatus{Running: true}
}
