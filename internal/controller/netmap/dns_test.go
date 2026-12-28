package netmap

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/dnsconf"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func dnsTestAudit(now int64) store.AuditInput {
	return store.AuditInput{Actor: "test", Action: store.AuditActionNetworkDNSUpdate, TargetType: "network", Outcome: "success", OccurredAt: now}
}

// Names and settings reach a 1.4 agent as deltas under the same policy revision,
// and a 1.3 agent not at all (ADR-209).
func TestDNSReachesAgents(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	s, netID, a, b := setupRelayMapDB(t, nowUnix)
	hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(nowUnix, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	rename := func(id store.ID, name string) {
		t.Helper()
		if _, err := s.RenameNode(ctx, store.RenameNodeParams{NetworkID: netID, NodeID: id, Name: name, NowUnix: nowUnix, Audit: dnsTestAudit(nowUnix)}); err != nil {
			t.Fatal(err)
		}
	}
	grant, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{GrantID: grant, NetworkID: netID, SourceNodeID: a, DestNodeID: b, CreatedAt: nowUnix, CreatedBy: "test", Audit: dnsTestAudit(nowUnix)}); err != nil {
		t.Fatal(err)
	}
	rename(a, "web")
	rename(b, "db")

	sentA, sentB := make(chan *controlv1.NetmapEnvelope, 8), make(chan *controlv1.NetmapEnvelope, 8)
	defer startSubDirect(t, ctx, hub, netID, a, 4, sentA)()
	defer startSubDirect(t, ctx, hub, netID, b, 3, sentB)()
	first := recvEnv(t, sentA)
	if v := first.GetSnapshot(); v.GetSelf().GetNodeName() != "web" || len(v.GetPeers()) != 1 || v.GetPeers()[0].GetNodeName() != "db" || v.GetDnsConfig() != nil {
		t.Fatalf("1.4 snapshot: %+v", v)
	}
	if v := recvEnv(t, sentB).GetSnapshot(); v.GetSelf().GetNodeName() != "" || v.GetPeers()[0].GetNodeName() != "" {
		t.Fatalf("1.3 snapshot has names: %+v", v)
	}
	next := func(what string) *controlv1.NetmapDelta {
		t.Helper()
		if err := hub.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(sentB) != 0 {
			t.Fatalf("%s: a 1.3 agent got %+v", what, <-sentB)
		}
		env := recvEnv(t, sentA)
		if env.GetPolicyRevision() != first.GetPolicyRevision() {
			t.Fatalf("%s moved the policy revision", what)
		}
		return env.GetDelta()
	}
	put := func(on bool) {
		t.Helper()
		if _, err := s.PutNetworkDNS(ctx, store.PutNetworkDNSParams{NetworkID: netID, Enabled: on, NowUnix: nowUnix, Audit: dnsTestAudit(nowUnix),
			SplitRoutes: []dnsconf.Route{{Domain: "corp.example", Servers: []string{"10.0.0.1"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	// The first poll only finds the position to start from.
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	put(true)
	d := next("DNS on")
	if c := d.GetDnsConfigUpdate(); c.GetBaseDomain() != dnsconf.DefaultBaseDomain || c.GetNetworkName() != "rm-net" || len(c.GetOverlayPrefixes()) != 2 ||
		len(c.GetSplitRoutes()) != 1 || len(d.GetUpsertPeers()) != 0 || d.GetSelfUpdate() != nil {
		t.Fatalf("DNS on: %+v", d)
	}
	rename(b, "db2")
	if d := next("a new name"); len(d.GetUpsertPeers()) != 1 || d.GetUpsertPeers()[0].GetNodeName() != "db2" || d.GetDnsConfigUpdate() != nil {
		t.Fatalf("a new name: %+v", d)
	}
	rename(b, "DB_3")
	if d := next("a name that is no label"); len(d.GetUpsertPeers()) != 1 || d.GetUpsertPeers()[0].GetNodeName() != "" {
		t.Fatalf("a name that is no label: %+v", d)
	}
	put(false)
	if c := next("DNS off").GetDnsConfigUpdate(); c == nil || c.GetBaseDomain() != "" {
		t.Fatalf("DNS off: %+v", c)
	}
}
