package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/policy"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

const policyNow = t0

type policyNet struct {
	t       *testing.T
	s       *sqlite.Store
	path    string
	net     store.ID
	a, b, c store.ID

	enroll    func(octet byte, name string) store.ID
	tryEnroll func(octet byte, name string) (store.ID, error)
}

func newPolicyNet(t *testing.T) *policyNet {
	t.Helper()
	p := &policyNet{t: t, path: filepath.Join(t.TempDir(), "policy.db")}
	p.open()
	p.net = addNetwork(t, p.s, "policy", "100.64.88.0/24", "fd12:3456:88::/48")
	p.tryEnroll = func(octet byte, name string) (store.ID, error) {
		t.Helper()
		params := makeNodeNameEnrollmentParams(t, p.net, createNodeNameTestCredential(t, p.s, p.net, policyNow), name, octet, policyNow)
		params.AllocateIPs = nil
		params.StaticIPv4 = &[4]byte{100, 64, 88, octet}
		params.StaticIPv6 = &[16]byte{0xfd, 0x12, 0x34, 0x56, 0, 0x88, 15: octet}
		res, err := p.s.EnrollNode(context.Background(), params)
		if err != nil {
			return store.ID{}, err
		}
		return res.Node.Node.NodeID, nil
	}
	p.enroll = func(octet byte, name string) store.ID {
		t.Helper()
		id, err := p.tryEnroll(octet, name)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	p.a, p.b, p.c = p.enroll(1, "a"), p.enroll(2, "b"), p.enroll(3, "c")
	return p
}

func (p *policyNet) open() {
	p.t.Helper()
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: p.path})
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = s.Close() })
	p.s = s
}

func (p *policyNet) reopen() {
	p.t.Helper()
	if err := p.s.Close(); err != nil {
		p.t.Fatal(err)
	}
	p.open()
}

func echoRule(from, to string) string {
	return fmt.Sprintf(`{"sources":[%q],"destinations":[%q],"protocol":"echo","destinationPorts":[]}`, from, to)
}

func nodeRule(from, to store.ID) string { return echoRule("node:"+from.String(), "node:"+to.String()) }

func policyText(rules, tests string) []byte {
	return fmt.Appendf(nil, `{"version":1,"groups":[],"allow":[%s],"tests":[%s]}`, rules, tests)
}

func echoTest(from, to store.ID, expect string) string {
	return fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"echo","destinationPort":"none","expect":%q}`, from, to, expect)
}

func (p *policyNet) publish(doc []byte) (*store.PolicyStatus, error) {
	return p.s.PublishPolicy(context.Background(), store.PublishPolicyParams{
		NetworkID: p.net, DocumentID: mustID(p.t), Document: doc, UserID: store.ID{9}, Actor: "user:test", NowUnix: policyNow + 10,
	})
}

func (p *policyNet) mustPublish(doc []byte) *store.PolicyStatus {
	p.t.Helper()
	st, err := p.publish(doc)
	if err != nil {
		p.t.Fatalf("publish: %v", err)
	}
	return st
}

func (p *policyNet) grantParams(from, to store.ID) store.CreateEchoGrantParams {
	id := mustID(p.t)
	return store.CreateEchoGrantParams{GrantID: id, NetworkID: p.net, SourceNodeID: from, DestNodeID: to,
		CreatedAt: policyNow, CreatedBy: "test", Audit: testAudit("grant.create", "echo_grant", &id, policyNow)}
}

func (p *policyNet) allow(from, to store.ID) {
	p.t.Helper()
	if _, err := p.s.CreateEchoGrant(context.Background(), p.grantParams(from, to)); err != nil {
		p.t.Fatal(err)
	}
}

func (p *policyNet) move(node store.ID, to store.NodeState) error {
	_, err := p.s.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
		NetworkID: p.net, NodeID: node, ToState: to, NowUnix: policyNow + 20, Audit: testAudit(stateAction[to], "node", &node, policyNow+20),
	})
	return err
}

// view describes what a node learns: > it may ping the peer, < the peer may ping it.
func (p *policyNet) view(node store.ID) string {
	p.t.Helper()
	in, err := p.s.ReadNetworkSnapshotForNodeAt(context.Background(), p.net, node, policyNow+30)
	if err != nil {
		p.t.Fatalf("snapshot: %v", err)
	}
	var out []string
	for _, peer := range in.Peers {
		s := peer.Node.Name
		if peer.MayInitiateEcho {
			s = ">" + s
		}
		if peer.InboundGrantID != nil {
			s = "<" + s
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (p *policyNet) wantViews(what, a, b, c string) {
	p.t.Helper()
	for i, want := range []string{a, b, c} {
		if got := p.view([]store.ID{p.a, p.b, p.c}[i]); got != want {
			p.t.Errorf("%s: node %c sees %q, want %q", what, 'a'+i, got, want)
		}
	}
}

func (p *policyNet) relay(from, to store.ID) bool {
	p.t.Helper()
	_, err := p.s.LookupRelayTokenEligibility(context.Background(), p.net, from, to, policyNow+30)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		p.t.Fatal(err)
	}
	return err == nil
}

// dump reads all rows, so that a refused change can be shown to have left nothing.
func (p *policyNet) dump() string {
	p.t.Helper()
	var out strings.Builder
	for _, table := range []string{"networks", "policy_revisions", "nodes", "echo_grants", "audit_events", "netmap_outbox"} {
		rows, err := p.s.RawDBForTesting().Query("SELECT * FROM " + table + " ORDER BY 1") // #nosec G202 -- fixed names.
		if err != nil {
			p.t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				p.t.Fatal(err)
			}
			fmt.Fprintf(&out, "%s %x\n", table, vals)
		}
		if err := rows.Close(); err != nil {
			p.t.Fatal(err)
		}
	}
	return out.String()
}

func (p *policyNet) lastAudit() store.AuditEvent {
	p.t.Helper()
	page, err := p.s.ListAuditEvents(context.Background(), &p.net, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil || len(page.Items) == 0 {
		p.t.Fatalf("audit: %v", err)
	}
	// Events of one second have no order, so the newest second must hold one event.
	return page.Items[len(page.Items)-1]
}

func wantRejected(t *testing.T, what string, err error, code, pointer string) {
	t.Helper()
	var e *store.PolicyRejectedError
	if !errors.As(err, &e) || e.Issue.Code != code || e.Issue.Pointer != pointer {
		t.Errorf("%s: %v (%+v), want %s at %q", what, err, e, code, pointer)
	}
}

func TestAB11_EchoImportExactEdges(t *testing.T) {
	p := newPolicyNet(t)
	ctx := context.Background()
	p.allow(p.a, p.b)
	p.allow(p.b, p.a)
	p.allow(p.c, p.a)
	p.wantViews("grants", "<>b <c", "<>a", ">a")

	st, err := p.s.ReadPolicy(ctx, p.net, policyNow+10)
	if err != nil || st.Active || st.DocumentRevision != 0 {
		t.Fatalf("legacy status %+v, %v", st, err)
	}
	for name, doc := range map[string][]byte{
		"empty":     policyText("", ""),
		"wider":     policyText(nodeRule(p.a, p.b)+","+nodeRule(p.b, p.a)+","+nodeRule(p.c, p.a)+","+nodeRule(p.c, p.b), ""),
		"with test": append(st.Document[:len(st.Document)-2:len(st.Document)-2], []byte(echoTest(p.a, p.b, "allow")+"]}")...),
	} {
		before := p.dump()
		if _, err := p.publish(doc); !errors.Is(err, store.ErrLegacyPreview) {
			t.Errorf("%s instead of the preview: %v", name, err)
		}
		if _, err := p.s.CheckPolicy(ctx, p.net, doc, policyNow+10); !errors.Is(err, store.ErrLegacyPreview) {
			t.Errorf("check of %s: %v", name, err)
		}
		if p.dump() != before {
			t.Errorf("%s: a refused conversion changed the database", name)
		}
	}
	got := p.mustPublish(append([]byte(" "), st.Document...)) // White space does not count.
	if !got.Active || got.Revision != st.Revision+1 || got.DocumentRevision != got.Revision {
		t.Fatalf("after conversion %+v", got)
	}
	if a := p.lastAudit(); a.Action != "policy.importEcho" || a.Actor != "user:test" || a.TargetType != "policy" {
		t.Errorf("audit %+v", a)
	}
	p.wantViews("policy", "<>b <c", "<>a", ">a")
	for _, pair := range []struct {
		from, to store.ID
		want     bool
	}{{p.a, p.b, true}, {p.c, p.a, true}, {p.a, p.c, true}, {p.b, p.c, false}, {p.c, p.b, false}} {
		if p.relay(pair.from, pair.to) != pair.want {
			t.Errorf("relay token for %v: want %v", pair, pair.want)
		}
	}
}

func TestPolicySingleAuthority(t *testing.T) {
	p := newPolicyNet(t)
	ctx := context.Background()
	p.allow(p.a, p.b)
	st, err := p.s.ReadPolicy(ctx, p.net, policyNow+10)
	if err != nil {
		t.Fatal(err)
	}
	p.mustPublish(st.Document)
	p.mustPublish(policyText(nodeRule(p.c, p.b), ""))
	p.reopen()

	// The grant row still exists. It must decide nothing.
	p.wantViews("policy only", "", "<c", ">b")
	if p.relay(p.a, p.b) || !p.relay(p.c, p.b) {
		t.Error("the relay follows the echo grant")
	}
	before := p.dump()
	_, err = p.s.CreateEchoGrant(ctx, p.grantParams(p.b, p.a))
	wantErr(t, "create", err, store.ErrPolicyActive)
	wantErr(t, "delete", p.s.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{NetworkID: p.net, SourceNodeID: p.a, DestNodeID: p.b,
		NowUnix: policyNow, Audit: testAudit("grant.revoke", "echo_grant", nil, policyNow)}), store.ErrPolicyActive)
	_, err = p.s.ListEchoGrants(ctx, p.net, store.PageRequest{})
	wantErr(t, "list", err, store.ErrPolicyActive)
	if p.dump() != before {
		t.Error("a refused grant command changed the database")
	}

	// A lost pointer or document is damage. The grants must not come back.
	db := p.s.RawDBForTesting()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("UPDATE networks SET policy_document_id = NULL"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, p.b, policyNow+30); !errors.Is(err, store.ErrStorage) {
		t.Errorf("snapshot without the pointer: %v", err)
	}
	if _, err := p.s.LookupRelayTokenEligibility(ctx, p.net, p.a, p.b, policyNow+30); !errors.Is(err, store.ErrStorage) {
		t.Errorf("relay without the pointer: %v", err)
	}
	if _, err := p.s.CreateEchoGrant(ctx, p.grantParams(p.b, p.c)); !errors.Is(err, store.ErrStorage) {
		t.Errorf("grant without the pointer: %v", err)
	}
	if _, err := db.Exec("UPDATE networks SET policy_document_id = (SELECT document_id FROM policy_revisions ORDER BY revision DESC LIMIT 1)"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"PRAGMA foreign_keys = OFF", "DELETE FROM policy_revisions", "PRAGMA foreign_keys = ON"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, p.b, policyNow+30); !errors.Is(err, store.ErrStorage) {
		t.Errorf("snapshot without the document: %v", err)
	}
	if _, err := p.s.LookupRelayTokenEligibility(ctx, p.net, p.a, p.b, policyNow+30); !errors.Is(err, store.ErrStorage) {
		t.Errorf("relay without the document: %v", err)
	}
	// Taking a node away still works (ADR-197), also with "null" as audit metadata.
	audit := testAudit("node.disable", "node", &p.c, policyNow+20)
	audit.MetadataJSON = "null"
	if _, err := p.s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: p.net, NodeID: p.c, ToState: store.NodeStateDisabled, NowUnix: policyNow + 20, Audit: audit,
	}); err != nil {
		t.Errorf("disable with a damaged policy: %v", err)
	}
	if err := p.move(p.a, store.NodeStateRemoved); err != nil {
		t.Errorf("removal with a damaged policy: %v", err)
	}
	if a := p.lastAudit(); !strings.Contains(a.MetadataJSON, `"unavailable":true`) {
		t.Errorf("audit of the removal: %s", a.MetadataJSON)
	}
}

func TestPolicyImportRollback(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	p.allow(p.a, p.b)
	if err := p.move(p.b, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	if _, err := p.s.ReadPolicy(ctx, p.net, policyNow+30); !errors.Is(err, store.ErrLegacyNotConvertible) {
		t.Errorf("grant of a disabled node: %v", err)
	}
	if _, err := p.publish(policyText("", "")); !errors.Is(err, store.ErrLegacyNotConvertible) {
		t.Errorf("publish over it: %v", err)
	}
	if err := p.move(p.b, store.NodeStateActive); err != nil {
		t.Fatal(err)
	}
	if _, err := p.s.ReadPolicy(ctx, p.net, policyNow+3700); !errors.Is(err, store.ErrLegacyNotConvertible) {
		t.Errorf("grant with an expired key: %v", err)
	}
	st, err := p.s.ReadPolicy(ctx, p.net, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	p.allow(p.b, p.c) // The preview is old now.
	if _, err := p.publish(st.Document); !errors.Is(err, store.ErrLegacyPreview) {
		t.Errorf("old preview: %v", err)
	}
}

func TestPolicyPublishAtomicAfterReopen(t *testing.T) {
	p := newPolicyNet(t)
	ctx := context.Background()
	first := policyText(nodeRule(p.a, p.b), echoTest(p.b, p.a, "deny"))
	second := policyText(nodeRule(p.b, p.a), "")
	st := p.mustPublish(first)
	if a := p.lastAudit(); a.Action != "policy.publish" || a.MetadataJSON !=
		fmt.Sprintf(`{"previousRevision":%d,"revision":%d,"ruleCount":1,"schemaVersion":1,"testCount":1}`, st.Revision-1, st.Revision) {
		t.Errorf("audit %s %s", a.Action, a.MetadataJSON)
	}
	pos, err := p.s.LatestOutboxCommitPos(ctx)
	if err != nil {
		t.Fatal(err)
	}
	events, err := p.s.ListOutboxAfter(ctx, p.net, pos-1, 10)
	if err != nil || len(events) != 1 || events[0].ChangeKind != store.PolicyUpdatedChangeKind || events[0].PolicyRevision != st.Revision || events[0].ScopeNodeID != nil {
		t.Errorf("outbox %+v, %v", events, err)
	}

	for _, step := range []sqlite.FaultStep{sqlite.FaultRevisionBump, sqlite.FaultPolicyInsert, sqlite.FaultPolicyHead,
		sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit} {
		before := p.dump()
		p.s.SetFaultHookForTesting(step)
		if _, err := p.publish(second); !errors.Is(err, store.ErrStorage) {
			t.Errorf("fault at %s: %v", step, err)
		}
		p.reopen()
		if p.dump() != before {
			t.Errorf("fault at %s left something behind", step)
		}
	}
	p.wantViews("after faults", ">b", "<a", "")
	before := p.dump()
	if again := p.mustPublish(first); again.Revision != st.Revision || p.dump() != before {
		t.Error("the same policy again wrote something")
	}
	p.mustPublish(second)
	p.wantViews("second", "<b", ">a", "")
	if back := p.mustPublish(first); back.Revision != st.Revision+2 {
		t.Errorf("an old policy came back at revision %d", back.Revision)
	}

	var got []uint64
	req := store.PageRequest{Limit: 1}
	for {
		page, err := p.s.ListPolicyVersions(ctx, p.net, req)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range page.Items {
			got = append(got, v.Revision)
			if v.Current != (v.Revision == st.Revision+2) || v.Origin != "publish" || v.CreatedBy != (store.ID{9}) {
				t.Errorf("version %+v", v)
			}
		}
		if req.Cursor = page.NextCursor; req.Cursor == "" {
			break
		}
	}
	if !reflect.DeepEqual(got, []uint64{st.Revision, st.Revision + 1, st.Revision + 2}) {
		t.Errorf("history %v", got)
	}
}

func TestPolicyRejectNoChange(t *testing.T) {
	p := newPolicyNet(t)
	ctx := context.Background()
	p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
	missing := mustID(t)
	addNetwork(t, p.s, "other", "100.64.89.0/24", "fd12:3456:89::/48")
	user := addUser(t, p.s, "outsider")
	before := p.dump()
	for _, c := range []struct {
		name, code, pointer string
		doc                 []byte
	}{
		{"syntax", "invalidJson", "", []byte(`{"version":1,`)},
		{"unknown node", "unresolvedSelector", "/allow/0/destinations/0", policyText(nodeRule(p.a, missing), "")},
		{"account without a role here", "unresolvedSelector", "/groups/0/users/0",
			[]byte(`{"version":1,"groups":[{"name":"g","users":["` + user.String() + `"]}],"allow":[],"tests":[]}`)},
		{"itself", "emptyMatch", "/allow/0", policyText(nodeRule(p.a, p.a), "")},
		{"prefix without an approved route", "emptyMatch", "/allow/0/destinations/0", policyText(echoRule("node:"+p.a.String(), "cidr:100.64.89.0/24"), "")},
		{"prefix wider than the overlay", "invalidSelector", "/allow/0/destinations/0", policyText(echoRule("node:"+p.a.String(), "cidr:100.64.0.0/10"), "")},
		{"failed test", "assertionFailed", "/tests/0/expect", policyText(nodeRule(p.a, p.b), echoTest(p.b, p.a, "allow"))},
	} {
		_, err := p.publish(c.doc)
		wantRejected(t, c.name, err, c.code, c.pointer)
		_, err = p.s.CheckPolicy(ctx, p.net, c.doc, policyNow+10)
		wantRejected(t, "check of "+c.name, err, c.code, c.pointer)
	}
	if p.dump() != before {
		t.Error("a refused policy changed the database")
	}
	// Both families together are one ping permission.
	p.mustPublish(policyText(echoRule("ip:100.64.88.3", "ip:100.64.88.1")+","+
		echoRule("ip:fd12:3456:88::3", "ip:fd12:3456:88::1"), ""))
	p.wantViews("both families", "<c", "", ">a")
}

func TestPolicyConcurrentWriters(t *testing.T) {
	s := newAccountStore(t)
	boss := signIn(t, s, "boss", 1, owner)
	net := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	tag := store.PolicyTag(net, 0)
	ids := []store.ID{mustID(t), mustID(t), mustID(t), mustID(t)}
	errs := make([]error, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			_, errs[i] = boss.as(s, store.PermPolicyWrite, store.Access{NetworkID: &net, Policy: true, IfMatch: &tag}).PublishPolicy(context.Background(),
				store.PublishPolicyParams{NetworkID: net, DocumentID: id, Document: policyText("", ""), UserID: boss.id, Actor: "user:boss", NowUnix: t0})
		})
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, store.ErrPrecondition) {
			t.Errorf("loser got %v", err)
		}
	}
	if won != 1 {
		t.Errorf("%d writers won", won)
	}
}

func TestAB15_PolicyRoleRevokedBeforeCommit(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	signIn(t, s, "boss", 1, owner)
	admin := signIn(t, s, "admin", 2, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netA})
	auditor := signIn(t, s, "auditor", 3, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netA})
	member := signIn(t, s, "member", 4, store.RoleGrant{Role: store.RoleMember, NetworkID: &netA})
	publish := func(who person, net store.ID) error {
		_, err := who.as(s, store.PermPolicyWrite, store.Access{NetworkID: &net}).PublishPolicy(ctx,
			store.PublishPolicyParams{NetworkID: net, DocumentID: mustID(t), Document: policyText("", ""), UserID: who.id, Actor: "user:x", NowUnix: t0})
		return err
	}
	read := func(who person, net store.ID) error {
		_, err := who.as(s, store.PermPolicyRead, store.Access{NetworkID: &net}).ReadPolicy(ctx, net, t0)
		return err
	}
	wantErr(t, "auditor publishes", publish(auditor, netA), store.ErrForbidden)
	wantErr(t, "member reads", read(member, netA), store.ErrForbidden)
	wantErr(t, "auditor reads", read(auditor, netA), nil)
	wantErr(t, "admin of A reads B", read(admin, netB), store.ErrNotFound)
	wantErr(t, "admin of A publishes in B", publish(admin, netB), store.ErrNotFound)
	page, err := s.ListRoleBindings(ctx, &netA, store.PageRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range page.Items {
		if b.UserID == admin.id {
			if _, err := s.RawDBForTesting().Exec(`DELETE FROM role_bindings WHERE binding_id = ?`, b.BindingID[:]); err != nil {
				t.Fatal(err)
			}
		}
	}
	wantErr(t, "admin without the role", publish(admin, netA), store.ErrNotFound)
}

func TestPolicyRemovalKeepsOtherTraffic(t *testing.T) {
	p := newPolicyNet(t)
	p.mustPublish(policyText(nodeRule(p.a, p.b)+","+nodeRule(p.b, p.c),
		echoTest(p.a, p.b, "allow")+","+echoTest(p.b, p.c, "allow")))
	before, err := p.s.GetNetwork(context.Background(), p.net)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.move(p.c, store.NodeStateRemoved); err != nil {
		t.Fatalf("a failing test held up a removal: %v", err)
	}
	if got := p.view(p.a); got != ">b" {
		t.Errorf("a sees %q after the removal of c", got)
	}
	if got := p.view(p.b); got != "<a" {
		t.Errorf("b sees %q after the removal of c", got)
	}
	st, err := p.s.ReadPolicy(context.Background(), p.net, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	if st.Revision != before.PolicyRevision+1 || !st.Active || st.WarningCount == 0 || st.WarningCount != len(st.Warnings) {
		t.Errorf("status %+v", st)
	}
	var meta struct {
		PolicyWarnings struct {
			Count    int
			Pointers []string
		}
	}
	a := p.lastAudit()
	if err := json.Unmarshal([]byte(a.MetadataJSON), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.PolicyWarnings.Count != st.WarningCount || !slices.Contains(meta.PolicyWarnings.Pointers, "/allow/1/destinations/0") ||
		!slices.Contains(meta.PolicyWarnings.Pointers, "/tests/1/expect") || strings.Contains(a.MetadataJSON, p.c.String()) {
		t.Errorf("audit %s", a.MetadataJSON)
	}

	// A new node with the old name and address is somebody else (ADR-197).
	if d := p.enroll(4, "c"); p.view(d) != "" {
		t.Errorf("the new node sees %q", p.view(d))
	}
}

func TestPolicyKeyExpiryAppliesAtOnce(t *testing.T) {
	p := newPolicyNet(t)
	p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
	if _, err := p.s.RawDBForTesting().Exec(`UPDATE node_public_keys SET expires_at = ? WHERE node_id = ?`, policyNow+25, p.b[:]); err != nil {
		t.Fatal(err)
	}
	if got := p.view(p.a); got != "" {
		t.Errorf("a sees %q with an expired key", got)
	}
	if p.relay(p.a, p.b) {
		t.Error("relay token for an expired key")
	}
	if _, err := p.s.RawDBForTesting().Exec(`UPDATE node_public_keys SET expires_at = ? WHERE node_id = ?`, policyNow+5, p.b[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := p.publish(policyText(nodeRule(p.b, p.a), "")); !isRejected(err, "unresolvedSelector") {
		t.Errorf("a new policy names a node with an expired key: %v", err)
	}
}

func isRejected(err error, code string) bool {
	var e *store.PolicyRejectedError
	return errors.As(err, &e) && e.Issue.Code == code
}

// A group may name only active users with a role in this network.
func TestPolicyUsersOfTheNetwork(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	addUser(t, s, "boss", owner)
	inA := addUser(t, s, "in-a", store.RoleGrant{Role: store.RoleMember, NetworkID: &netA})
	inB := addUser(t, s, "in-b", store.RoleGrant{Role: store.RoleMember, NetworkID: &netB})
	check := func(user store.ID) error {
		_, err := s.CheckPolicy(ctx, netA, fmt.Appendf(nil, `{"version":1,"groups":[{"name":"g","users":[%q]}],"allow":[],"tests":[]}`, user), t0)
		return err
	}
	if err := check(inA); err != nil {
		t.Errorf("member of the network: %v", err)
	}
	if err := check(inB); !isRejected(err, "unresolvedSelector") {
		t.Errorf("member of another network: %v", err)
	}
	if _, err := s.RawDBForTesting().Exec(`UPDATE users SET state = 'disabled', disabled_at = ? WHERE user_id = ?`, t0, inA[:]); err != nil {
		t.Fatal(err)
	}
	if err := check(inA); !isRejected(err, "unresolvedSelector") {
		t.Errorf("disabled user: %v", err)
	}

	// The history of one network shows nothing of another.
	if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{NetworkID: netA, DocumentID: mustID(t), Document: policyText("", ""),
		UserID: store.ID{9}, Actor: "user:x", NowUnix: t0}); err != nil {
		t.Fatal(err)
	}
	for net, want := range map[store.ID]int{netA: 1, netB: 0} {
		page, err := s.ListPolicyVersions(ctx, net, store.PageRequest{Limit: 10})
		if err != nil || len(page.Items) != want {
			t.Errorf("history: %+v, %v, want %d versions", page, err, want)
		}
	}
}

func TestPolicyCapacity(t *testing.T) {
	p := newPolicyNet(t)
	p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
	for i := 3; i < policy.MaxNodes; i++ {
		p.enroll(byte(i+1), fmt.Sprintf("n%d", i))
	}
	if _, err := p.tryEnroll(201, "extra"); !errors.Is(err, store.ErrPoolExhausted) {
		t.Errorf("enrollment of node 51: %v", err)
	}
	fill := func() error {
		// The 51st node would make the policy unusable for all others.
		_, err := p.s.RawDBForTesting().Exec(`UPDATE nodes SET state = 'disabled' WHERE node_id = ?`, p.c[:])
		if err != nil {
			t.Fatal(err)
		}
		p.enroll(200, "last")
		return p.move(p.c, store.NodeStateActive)
	}
	if err := fill(); !errors.Is(err, store.ErrPoolExhausted) {
		t.Errorf("node 51: %v", err)
	}
	if got := p.view(p.a); got != ">b" {
		t.Errorf("a sees %q in a full network", got)
	}
}

func TestPolicyNetworkDeletion(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	net := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{NetworkID: net, DocumentID: mustID(t), Document: policyText("", ""),
		UserID: store.ID{9}, Actor: "user:x", NowUnix: t0}); err != nil {
		t.Fatal(err)
	}
	params := store.DeleteNetworkParams{NetworkID: net, Audit: auditOf(store.AuditActionNetworkDelete)}
	// Agents may still have to read the event of the publication.
	wantErr(t, "deletion before the event is pruned", s.DeleteNetwork(ctx, params), store.ErrForeignKey)
	if _, err := s.PruneOutbox(ctx, store.PruneOutboxParams{CutoffUnix: t0 + 1}); err != nil {
		t.Fatal(err)
	}
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if err := s.DeleteNetwork(ctx, params); err == nil {
		t.Fatal("deletion without its audit event")
	}
	s.SetFaultHookForTesting("")
	if st, err := s.ReadPolicy(ctx, net, t0); err != nil || !st.Active {
		t.Fatalf("a failed deletion lost the policy: %+v, %v", st, err)
	}
	if err := s.DeleteNetwork(ctx, params); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.RawDBForTesting().QueryRow(`SELECT COUNT(*) FROM policy_revisions`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d versions left, %v", left, err)
	}
}

// replaceDocument changes the policy in force to one that no publication
// accepts. Nodes that join later can make a policy too large in the same way.
func (p *policyNet) replaceDocument(rules string) {
	p.t.Helper()
	res, err := p.s.RawDBForTesting().Exec(`UPDATE policy_revisions SET document = ?
		WHERE document_id = (SELECT policy_document_id FROM networks WHERE network_id = ?)`, string(policyText(rules, "")), p.net[:])
	if err != nil {
		p.t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		p.t.Fatalf("%d documents replaced", n)
	}
}

func portRule(from, to, protocol string, ports ...string) string {
	return fmt.Sprintf(`{"sources":[%q],"destinations":[%q],"protocol":%q,"destinationPorts":[%s]}`, from, to, protocol, strings.Join(ports, ","))
}

func TestAB10_SnapshotCarriesPermissions(t *testing.T) {
	p := newPolicyNet(t)
	ctx := context.Background()
	read := func(node store.ID) (bool, map[string][2]string) {
		t.Helper()
		in, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, node, policyNow+30)
		if err != nil {
			t.Fatal(err)
		}
		peers := map[string][2]string{}
		for _, peer := range in.Peers {
			peers[peer.Node.Name] = [2]string{fmt.Sprint(peer.Inbound), fmt.Sprint(peer.Outbound)}
		}
		return in.PolicyActive, peers
	}
	want := func(what string, node store.ID, active bool, peers map[string][2]string) {
		t.Helper()
		if gotActive, got := read(node); gotActive != active || !reflect.DeepEqual(got, peers) {
			t.Errorf("%s: %t %v, want %t %v", what, gotActive, got, active, peers)
		}
	}
	p.allow(p.a, p.b)
	want("grants decide", p.b, false, map[string][2]string{"a": {"[]", "[]"}})
	p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
	echo := "[{false echo []} {true echo []}]"
	want("ping, destination", p.b, true, map[string][2]string{"a": {echo, "[]"}})
	want("ping, source", p.a, true, map[string][2]string{"b": {"[]", echo}})
	want("ping, other node", p.c, true, map[string][2]string{})

	a, b := "node:"+p.a.String(), "node:"+p.b.String()
	p.mustPublish(policyText(portRule(a, "ip:100.64.88.2", "tcp", "22", `{"from":80,"to":90}`), ""))
	ports := "[{false tcp [{22 22} {80 90}]}]"
	want("tcp, destination", p.b, true, map[string][2]string{"a": {ports, "[]"}})
	want("tcp, source", p.a, true, map[string][2]string{"b": {"[]", ports}})
	want("tcp, other node", p.c, true, map[string][2]string{})
	if !p.relay(p.a, p.b) || !p.relay(p.b, p.a) || p.relay(p.a, p.c) {
		t.Error("a relay token must follow the TCP rule, in both directions, and nothing else")
	}

	// 65 separate ranges for one peer do not fit into a message: both ends lose
	// the view instead of getting a part of it.
	var odd []string
	for i := range policy.MaxViewRanges {
		odd = append(odd, fmt.Sprint(1+2*i))
	}
	p.replaceDocument(portRule(a, b, "tcp", odd...) + "," + portRule(a, b, "tcp", "1000") + "," + nodeRule(p.c, p.a))
	want("too large, destination", p.b, true, map[string][2]string{})
	want("too large, source", p.a, true, map[string][2]string{})
	want("too large, a view that fits", p.c, true, map[string][2]string{"a": {"[]", echo}})
	if p.relay(p.a, p.b) || p.relay(p.b, p.a) || p.relay(p.c, p.a) {
		t.Error("a relay token for nodes that do not see each other")
	}
	st, err := p.s.ReadPolicy(ctx, p.net, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Warnings, func(w store.PolicyIssue) bool {
		return w.Code == string(policy.CodeLimitExceeded) && w.Pointer == "/allow"
	}) {
		t.Errorf("no warning about the size: %+v", st.Warnings)
	}
}

// ADR-203: the protocol version of a node decides what its view contains, so
// with a policy a change of it needs a new revision.
func TestAB10_NodeNetmapFilter(t *testing.T) {
	p := newPolicyNet(t)
	ctx := context.Background()
	state := func(node store.ID) (uint64, int64, bool) {
		t.Helper()
		in, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, node, policyNow+30)
		if err != nil {
			t.Fatal(err)
		}
		return in.PolicyRevision, in.HighWaterCommitPos, in.Sent.Filter
	}
	set := func(node store.ID, filter bool) {
		t.Helper()
		if err := p.s.SetNodeNetmapContents(ctx, p.net, node, store.NetmapContents{Filter: filter}, policyNow+20); err != nil {
			t.Fatal(err)
		}
	}
	rev, pos, sent := state(p.a)
	if sent {
		t.Fatal("a new node starts with a filter")
	}
	set(p.a, true)
	if r, h, s := state(p.a); r != rev || h != pos || !s {
		t.Errorf("without a policy: revision %d to %d, event %d to %d, filter %t", rev, r, pos, h, s)
	}
	p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
	rev, pos, _ = state(p.a)
	set(p.a, true)
	if r, h, _ := state(p.a); r != rev || h != pos {
		t.Error("the same version moved the revision")
	}
	set(p.a, false)
	if r, h, s := state(p.a); r != rev+1 || h != pos+1 || s {
		t.Errorf("another version: revision %d to %d, event %d to %d, filter %t", rev, r, pos, h, s)
	}
	if _, _, s := state(p.b); s {
		t.Error("the filter of another node changed")
	}
	if err := p.move(p.c, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	rev, _, _ = state(p.a)
	set(p.c, true)
	if r, _, _ := state(p.a); r != rev {
		t.Error("a disabled node moved the revision")
	}
}

func TestSQLite_PolicyNamesNodesWithoutPortFilter(t *testing.T) {
	p := newPolicyNet(t)
	ctx := context.Background()

	// Create a second network with an active node that still has netmap_filter = 0.
	otherNet := addNetwork(t, p.s, "other", "100.64.89.0/24", "fd12:3456:89::/48")
	otherParams := makeNodeNameEnrollmentParams(t, otherNet, createNodeNameTestCredential(t, p.s, otherNet, policyNow), "other-a", 10, policyNow)
	otherParams.AllocateIPs = nil
	otherParams.StaticIPv4 = &[4]byte{100, 64, 89, 10}
	otherParams.StaticIPv6 = &[16]byte{0xfd, 0x12, 0x34, 0x56, 0, 0x89, 15: 10}
	if _, err := p.s.EnrollNode(ctx, otherParams); err != nil {
		t.Fatal(err)
	}

	// p.a has netmap_filter = 1, p.b stays active with 0, p.c is disabled with 0.
	if err := p.s.SetNodeNetmapContents(ctx, p.net, p.a, store.NetmapContents{Filter: true}, policyNow+1); err != nil {
		t.Fatal(err)
	}
	if err := p.move(p.c, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}

	echoDoc := policyText(nodeRule(p.a, p.b), "")
	tcpDoc := policyText(portRule("node:"+p.a.String(), "node:"+p.b.String(), "tcp", "443"), "")

	wantNodes := func(what string, got []store.ID, want ...store.ID) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", what, got, want)
		}
	}

	// Nothing is reported before a policy is published.
	st, err := p.s.ReadPolicy(ctx, p.net, policyNow+10)
	if err != nil {
		t.Fatal(err)
	}
	wantNodes("read legacy", st.UnfilteredNodes)

	chk, err := p.s.CheckPolicy(ctx, p.net, echoDoc, policyNow+10)
	if err != nil {
		t.Fatal(err)
	}
	wantNodes("check echo", chk.UnfilteredNodes)

	chk, err = p.s.CheckPolicy(ctx, p.net, tcpDoc, policyNow+10)
	if err != nil {
		t.Fatal(err)
	}
	wantNodes("check tcp", chk.UnfilteredNodes, p.b)

	st = p.mustPublish(echoDoc)
	wantNodes("publish echo", st.UnfilteredNodes)
	st, err = p.s.ReadPolicy(ctx, p.net, policyNow+10)
	if err != nil {
		t.Fatal(err)
	}
	wantNodes("read echo", st.UnfilteredNodes)

	st = p.mustPublish(tcpDoc)
	wantNodes("publish tcp", st.UnfilteredNodes, p.b)
	st, err = p.s.ReadPolicy(ctx, p.net, policyNow+10)
	if err != nil {
		t.Fatal(err)
	}
	wantNodes("read tcp", st.UnfilteredNodes, p.b)

	// Check uses the submitted policy, not the published one.
	chk, err = p.s.CheckPolicy(ctx, p.net, echoDoc, policyNow+10)
	if err != nil {
		t.Fatal(err)
	}
	wantNodes("check echo over tcp", chk.UnfilteredNodes)

	// An older node that only needs ping keeps its peers (ADR-202).
	if err := p.move(p.c, store.NodeStateActive); err != nil {
		t.Fatal(err)
	}
	st = p.mustPublish(policyText(nodeRule(p.a, p.c)+","+portRule("node:"+p.a.String(), "node:"+p.b.String(), "tcp", "443"), ""))
	wantNodes("an older node with ping only", st.UnfilteredNodes, p.b)
}
