package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/dnsconf"
)

func dnsAudit(action string) store.AuditInput {
	return store.AuditInput{Actor: "test", Action: action, TargetType: "network", Outcome: "success", OccurredAt: t0}
}

func putDNS(s store.Repository, net store.ID, on bool, routes ...dnsconf.Route) (*store.NetworkDNS, error) {
	return s.PutNetworkDNS(context.Background(), store.PutNetworkDNSParams{
		NetworkID: net, Enabled: on, SplitRoutes: routes, NowUnix: t0 + 5, Audit: dnsAudit(store.AuditActionNetworkDNSUpdate)})
}

func setBase(s store.Repository, domain string) error {
	_, err := s.UpdateDNSSettings(context.Background(), store.UpdateDNSSettingsParams{
		BaseDomain: domain, NowUnix: t0 + 5, Audit: dnsAudit(store.AuditActionDNSSettingsUpdate)})
	return err
}

// events returns the kinds of the netmap events after a position and checks that
// none of them moved the policy revision.
func (p *policyNet) events(after *int64) string {
	p.t.Helper()
	evs, err := p.s.ListOutboxAfter(context.Background(), p.net, *after, 100)
	if err != nil {
		p.t.Fatal(err)
	}
	kinds := ""
	net, err := p.s.GetNetwork(context.Background(), p.net)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, e := range evs {
		if e.PolicyRevision != net.PolicyRevision {
			p.t.Errorf("%s has revision %d, the network has %d", e.ChangeKind, e.PolicyRevision, net.PolicyRevision)
		}
		kinds += e.ChangeKind + " "
		*after = e.CommitPos
	}
	return kinds
}

func TestDNSConfiguration(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	pos, err := p.s.LatestOutboxCommitPos(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(what, kinds string) {
		t.Helper()
		if got := p.events(&pos); got != kinds {
			t.Errorf("%s: events %q, want %q", what, got, kinds)
		}
	}
	view := func() *store.NetworkDNS {
		t.Helper()
		in, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, p.a, t0)
		if err != nil {
			t.Fatal(err)
		}
		return in.DNS
	}

	d, err := p.s.GetNetworkDNS(ctx, p.net)
	if err != nil || d.Enabled || d.UpdatedAt != 0 || d.BaseDomain != dnsconf.DefaultBaseDomain || len(d.SplitRoutes) != 0 || view() != nil {
		t.Fatalf("a new network: %+v, %v", d, err)
	}
	if _, err := putDNS(p.s, p.net, false, dnsconf.Route{Domain: "corp.example", Servers: []string{"10.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	expect("a change while DNS is off", "")
	if _, err := putDNS(p.s, p.net, true, dnsconf.Route{Domain: "corp.example", Servers: []string{"10.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	expect("DNS on", "network.dns ")
	if v := view(); v == nil || v.NetworkName != "policy" || fmt.Sprint(v.SplitRoutes) != "[{corp.example [10.0.0.1:53]}]" {
		t.Fatalf("snapshot DNS %+v", v)
	}

	wantErr(t, "a base domain inside a route", setBase(p.s, "vpn.corp.example"), dnsconf.ErrRouteConflict)
	wantErr(t, "a bad base domain", setBase(p.s, "internal"), store.ErrInvalidInput)
	wantErr(t, "a new base domain", setBase(p.s, "vpn.example"), nil)
	expect("a new base domain", "network.dns ")
	_, err = putDNS(p.s, p.net, true, dnsconf.Route{Domain: "x.vpn.example", Servers: []string{"10.0.0.1"}})
	wantErr(t, "a route below the base domain", err, store.ErrConflict)

	rename := func(name string) error {
		n, err := p.s.GetNetwork(ctx, p.net)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.s.UpdateNetwork(ctx, store.UpdateNetworkParams{NetworkID: p.net, Name: name, IPv4Prefix: n.IPv4Prefix,
			NodeKeyLifetimeS: n.NodeKeyLifetimeS, NowUnix: t0 + 6, Audit: dnsAudit(store.AuditActionNetworkUpdate)})
		return err
	}
	wantErr(t, "a network name that is no label", rename("My_Net"), store.ErrNotDNSLabel)
	expect("refused changes", "")
	wantErr(t, "a new network name", rename("office"), nil)
	expect("a new network name", "network.dns ")
	if v := view(); v.NetworkName != "office" || v.BaseDomain != "vpn.example" {
		t.Fatalf("snapshot DNS %+v", v)
	}

	node := func(name string) {
		t.Helper()
		if _, err := p.s.RenameNode(ctx, store.RenameNodeParams{NetworkID: p.net, NodeID: p.b, Name: name, NowUnix: t0 + 7, Audit: dnsAudit("node.rename")}); err != nil {
			t.Fatal(err)
		}
	}
	node("b2")
	expect("a new node name", "node.renamed ")
	node("b2")
	expect("the same node name", "")

	if _, err := putDNS(p.s, p.net, false); err != nil {
		t.Fatal(err)
	}
	expect("DNS off", "network.dns ")
	wantErr(t, "a free name while DNS is off", rename("My_Net"), nil)
	expect("a rename while DNS is off", "")
	_, err = putDNS(p.s, p.net, true)
	wantErr(t, "DNS on without a label", err, store.ErrNotDNSLabel)
	if view() != nil {
		t.Fatal("the snapshot still has DNS")
	}
}

func TestSQLite_DNSRouteLimitNoPartial(t *testing.T) {
	p := newPolicyNet(t)
	routes := make([]dnsconf.Route, dnsconf.MaxSplitRoutes+1)
	for i := range routes {
		routes[i] = dnsconf.Route{Domain: fmt.Sprintf("r%02d.example", i), Servers: []string{"10.0.0.1:53"}}
	}
	if _, err := putDNS(p.s, p.net, true, routes[1:]...); err != nil {
		t.Fatal(err)
	}
	_, err := putDNS(p.s, p.net, false, routes...)
	wantErr(t, "33 routes", err, dnsconf.ErrTooManyRoutes)
	if d, err := p.s.GetNetworkDNS(context.Background(), p.net); err != nil || !d.Enabled || len(d.SplitRoutes) != dnsconf.MaxSplitRoutes {
		t.Fatalf("after the refusal: %+v, %v", d, err)
	}
}

func TestSQLite_DNSConfigAuditAtomicRollback(t *testing.T) {
	ctx := context.Background()
	withOutbox := []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit}
	noOutbox := []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultCommit}
	cases := []struct {
		name  string
		on    bool
		steps []sqlite.FaultStep
		apply func(*policyNet) error
	}{
		{
			name:  "PutNetworkDNS_OnToOffWithRoute",
			on:    true,
			steps: withOutbox,
			apply: func(p *policyNet) error {
				_, err := putDNS(p.s, p.net, false, dnsconf.Route{Domain: "corp.example", Servers: []string{"10.0.0.1"}})
				return err
			},
		},
		{
			name:  "PutNetworkDNS_OffToOffWithRoute",
			on:    false,
			steps: noOutbox,
			apply: func(p *policyNet) error {
				_, err := putDNS(p.s, p.net, false, dnsconf.Route{Domain: "corp.example", Servers: []string{"10.0.0.1"}})
				return err
			},
		},
		{
			name:  "PutNetworkDNS_OffToOn",
			on:    false,
			steps: withOutbox,
			apply: func(p *policyNet) error {
				_, err := putDNS(p.s, p.net, true, dnsconf.Route{Domain: "corp.example", Servers: []string{"10.0.0.1"}})
				return err
			},
		},
		{
			name:  "UpdateDNSSettings",
			on:    true,
			steps: withOutbox,
			apply: func(p *policyNet) error {
				return setBase(p.s, "vpn.example")
			},
		},
		{
			name:  "UpdateNetwork_RenameWithDNSOn",
			on:    true,
			steps: withOutbox,
			apply: func(p *policyNet) error {
				n, err := p.s.GetNetwork(ctx, p.net)
				if err != nil {
					return err
				}
				_, err = p.s.UpdateNetwork(ctx, store.UpdateNetworkParams{
					NetworkID: p.net, Name: "office", IPv4Prefix: n.IPv4Prefix,
					NodeKeyLifetimeS: n.NodeKeyLifetimeS, NowUnix: t0 + 6,
					Audit: dnsAudit(store.AuditActionNetworkUpdate),
				})
				return err
			},
		},
		{
			name:  "RenameNode_WithDNSOn",
			on:    true,
			steps: withOutbox,
			apply: func(p *policyNet) error {
				_, err := p.s.RenameNode(ctx, store.RenameNodeParams{
					NetworkID: p.net, NodeID: p.b, Name: "b2", NowUnix: t0 + 7,
					Audit: dnsAudit(store.AuditActionNodeRename),
				})
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPolicyNet(t)
			if tc.on {
				if _, err := putDNS(p.s, p.net, true); err != nil {
					t.Fatal(err)
				}
			}
			before := allRows(t, p.s)
			for _, step := range tc.steps {
				if !t.Run(string(step), func(t *testing.T) {
					p.s.SetFaultHookForTesting(step)
					if err := tc.apply(p); !errors.Is(err, store.ErrStorage) {
						t.Errorf("expected injected storage failure, got %v", err)
					}
					p.reopen()
					if !reflect.DeepEqual(allRows(t, p.s), before) {
						t.Error("database rows changed after rollback and reopen")
					}
				}) {
					return
				}
			}
			if err := tc.apply(p); err != nil {
				t.Fatalf("without injection: %v", err)
			}
			if reflect.DeepEqual(allRows(t, p.s)["audit_events"], before["audit_events"]) {
				t.Error("no audit event written without injection")
			}
		})
	}
}

func TestAB15_DNSConfigStoreAccess(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	boss := signIn(t, s, "boss", 1, owner)
	admin := signIn(t, s, "admin", 2, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netA})
	member := signIn(t, s, "member", 3, store.RoleGrant{Role: store.RoleMember, NetworkID: &netA})
	d, err := s.GetNetworkDNS(ctx, netA)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := s.GetDNSSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tag, base, stale := d.Tag(), settings.Tag(), store.Tag{1}
	put := func(who person, net store.ID, tag *store.Tag) error {
		_, err := putDNS(who.as(s, store.PermNetworkUpdate, store.Access{NetworkID: &net, DNS: true, IfMatch: tag}), net, true)
		return err
	}
	change := func(who person, tag *store.Tag) error {
		return setBase(who.as(s, store.PermNetworkUpdate, store.Access{DNS: true, IfMatch: tag}), "vpn.example")
	}
	wantErr(t, "a member changes A", put(member, netA, &tag), store.ErrForbidden)
	wantErr(t, "the admin of A changes B", put(admin, netB, &tag), store.ErrNotFound)
	wantErr(t, "a stale tag", put(admin, netA, &stale), store.ErrPrecondition)
	wantErr(t, "the admin of A changes A", put(admin, netA, &tag), nil)
	wantErr(t, "the old tag again", put(admin, netA, &tag), store.ErrPrecondition)
	wantErr(t, "a network admin changes the base domain", change(admin, &base), store.ErrForbidden)
	wantErr(t, "an owner with a stale tag", change(boss, &stale), store.ErrPrecondition)
	wantErr(t, "an owner changes the base domain", change(boss, &base), nil)
}
