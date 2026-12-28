package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func (p *policyNet) tag(name string) store.ID {
	p.t.Helper()
	id := mustID(p.t)
	if _, err := p.s.CreateTag(context.Background(), store.CreateTagParams{
		TagID: id, NetworkID: p.net, Name: name, NowUnix: policyNow, Audit: testAudit("tag.create", "tag", &id, policyNow),
	}); err != nil {
		p.t.Fatal(err)
	}
	return id
}

func (p *policyNet) setTags(node store.ID, tags ...store.ID) (*store.NodeRecord, error) {
	return p.s.SetNodeTags(context.Background(), store.SetNodeTagsParams{
		NetworkID: p.net, NodeID: node, TagIDs: tags, NowUnix: policyNow + 6, Audit: testAudit("node.tags.set", "node", &node, policyNow+6),
	})
}

func (p *policyNet) own(node, user store.ID) error {
	_, err := p.s.SetNodeOwner(context.Background(), store.SetNodeOwnerParams{
		NetworkID: p.net, NodeID: node, UserID: user, NowUnix: policyNow + 5, Audit: testAudit("node.owner.set", "node", &node, policyNow+5),
	})
	return err
}

func (p *policyNet) node(id store.ID) *store.NodeRecord {
	p.t.Helper()
	n, err := p.s.GetNode(context.Background(), p.net, id)
	if err != nil {
		p.t.Fatal(err)
	}
	return n
}

func (p *policyNet) deleteTag(id store.ID, now int64) error {
	return p.s.DeleteTag(context.Background(), store.DeleteTagParams{NetworkID: p.net, TagID: id, NowUnix: now, Audit: testAudit("tag.delete", "tag", &id, now)})
}

// changes counts what every visible change must leave behind.
func (p *policyNet) changes() [3]int {
	return [3]int{
		countRows(p.t, p.s, `SELECT COUNT(*) FROM audit_events`), countRows(p.t, p.s, `SELECT COUNT(*) FROM netmap_outbox`),
		countRows(p.t, p.s, `SELECT policy_revision FROM networks WHERE network_id = ?`, p.net[:]),
	}
}

func memberOf(net store.ID) store.RoleGrant {
	return store.RoleGrant{Role: store.RoleMember, NetworkID: &net}
}

func TestSQLite_P308_TagCatalog(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	b, a := p.tag("web"), p.tag("db")
	other := addNetwork(t, p.s, "other", "100.65.0.0/16", "fd00:b::/48")

	tags, err := p.s.ListTags(ctx, p.net)
	if err != nil || len(tags) != 2 || tags[0].TagID != a || tags[1].Name != "web" {
		t.Fatalf("tags = %+v, %v", tags, err)
	}
	if tags, err := p.s.ListTags(ctx, other); err != nil || len(tags) != 0 {
		t.Fatalf("another network shows %+v, %v", tags, err)
	}
	_, err = p.s.GetTag(ctx, other, a)
	wantErr(t, "a tag through another network", err, store.ErrNotFound)

	create := func(net store.ID, name string) error {
		id := mustID(t)
		_, err := p.s.CreateTag(ctx, store.CreateTagParams{TagID: id, NetworkID: net, Name: name, NowUnix: policyNow, Audit: testAudit("tag.create", "tag", &id, policyNow)})
		return err
	}
	rename := func(id store.ID, name string) error {
		_, err := p.s.RenameTag(ctx, store.RenameTagParams{TagID: id, NetworkID: p.net, Name: name, NowUnix: policyNow, Audit: testAudit("tag.rename", "tag", &id, policyNow)})
		return err
	}
	before := p.changes()
	for _, name := range []string{"", "Web", "9web", "-web", "we b", "wéb", "web\n", strings.Repeat("a", 33)} {
		wantErr(t, fmt.Sprintf("create %q", name), create(p.net, name), store.ErrInvalidInput)
		wantErr(t, fmt.Sprintf("rename to %q", name), rename(a, name), store.ErrInvalidInput)
	}
	wantErr(t, "a name twice", create(p.net, "web"), store.ErrConflict)
	wantErr(t, "rename to a used name", rename(a, "web"), store.ErrConflict)
	wantErr(t, "rename a missing tag", rename(mustID(t), "x"), store.ErrNotFound)
	wantErr(t, "a missing network", create(mustID(t), "x"), store.ErrNotFound)
	if got := p.changes(); got != before {
		t.Fatalf("refused changes left traces: %v, before %v", got, before)
	}
	wantErr(t, "the same name in another network", create(other, "web"), nil)
	wantErr(t, "rename", rename(b, strings.Repeat("a", 32)), nil)

	for i := range store.MaxTagsPerNetwork - 2 {
		wantErr(t, "fill the catalog", create(p.net, fmt.Sprintf("t%d", i)), nil)
	}
	wantErr(t, "one tag too many", create(p.net, "last"), store.ErrTagLimit)
}

// ADR-205: a node has an owner or tags, never both, and only an own operation
// gives it a first owner.
func TestAB15_OwnerOrTags(t *testing.T) {
	p := newPolicyNet(t)
	web, db := p.tag("web"), p.tag("db")
	alice := addUser(t, p.s, "alice", memberOf(p.net))
	other := addNetwork(t, p.s, "other", "100.65.0.0/16", "fd00:b::/48")
	foreign := mustID(t)
	if _, err := p.s.CreateTag(context.Background(), store.CreateTagParams{TagID: foreign, NetworkID: other, Name: "web", NowUnix: t0, Audit: testAudit("tag.create", "tag", &foreign, t0)}); err != nil {
		t.Fatal(err)
	}

	wantErr(t, "a first owner", p.own(p.a, alice), nil)
	wantErr(t, "a second owner", p.own(p.a, alice), store.ErrConflict)
	wantErr(t, "a missing account", p.own(p.b, mustID(t)), store.ErrNotFound)

	before := p.changes()
	for what, tags := range map[string][]store.ID{"foreign": {web, foreign}, "missing": {mustID(t)}} {
		_, err := p.setTags(p.a, tags...)
		wantErr(t, what+" tag", err, store.ErrUnknownTag)
	}
	many := make([]store.ID, store.MaxTagsPerNode+1)
	for i := range many {
		many[i] = mustID(t)
	}
	_, err := p.setTags(p.a, many...)
	wantErr(t, "too many tags", err, store.ErrInvalidInput)
	if p.node(p.a).Node.OwnerUserID == nil || p.changes() != before {
		t.Fatal("a refused request changed something")
	}

	n, err := p.setTags(p.a, web, db, web)
	if err != nil || n.Node.OwnerUserID != nil || len(n.TagIDs) != 2 || !slices.Contains(n.TagIDs, web) {
		t.Fatalf("tagged node = %+v, %v", n, err)
	}
	if got := p.changes(); got != [3]int{before[0] + 1, before[1] + 1, before[2] + 1} {
		t.Fatalf("one change made %v after %v", got, before)
	}
	if m := p.lastAudit().MetadataJSON; !strings.Contains(m, `"previousOwnerCleared":true`) || !strings.Contains(m, web.String()) {
		t.Fatalf("audit metadata %s", m)
	}
	before = p.changes()
	if _, err := p.setTags(p.a, db, web); err != nil || p.changes() != before {
		t.Fatalf("the same tags again: %v, %v after %v", err, p.changes(), before)
	}
	wantErr(t, "an owner for a tagged node", p.own(p.a, alice), store.ErrNodeTagged)

	// The triggers hold where the code would fail.
	raw := p.s.RawDBForTesting()
	if _, err := raw.Exec(`UPDATE nodes SET owner_user_id = ? WHERE node_id = ?`, alice[:], p.a[:]); err == nil {
		t.Error("SQL gave a tagged node an owner")
	}
	wantErr(t, "an owner for b", p.own(p.b, alice), nil)
	if _, err := raw.Exec(`INSERT INTO node_tags (network_id, node_id, tag_id) VALUES (?, ?, ?)`, p.net[:], p.b[:], web[:]); err == nil {
		t.Error("SQL tagged a node with an owner")
	}

	if n, err := p.setTags(p.a); err != nil || len(n.TagIDs) != 0 || n.Node.OwnerUserID != nil {
		t.Fatalf("without tags = %+v, %v: the old owner must not return", n, err)
	}
	wantErr(t, "remove a node", p.move(p.a, store.NodeStateRemoved), nil)
	_, err = p.setTags(p.a, web)
	wantErr(t, "tags for a removed node", err, store.ErrInvalidTransition)
	wantErr(t, "an owner for a removed node", p.own(p.a, alice), store.ErrInvalidTransition)
}

func TestSQLite_P308_KeyTagsAndTagDelete(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	web, db, idle := p.tag("web"), p.tag("db"), p.tag("idle")
	issue := func(tags ...store.ID) (store.ID, []byte, error) {
		t.Helper()
		return createTaggedCredential(t, p.s, p.net, policyNow, tags...)
	}
	before := p.changes()
	_, _, err := issue(web, mustID(t))
	wantErr(t, "a key with an unknown tag", err, store.ErrUnknownTag)
	if p.changes() != before || countRows(t, p.s, `SELECT COUNT(*) FROM preauth_credential_tags`) != 0 {
		t.Fatal("a refused key left traces")
	}
	key, token, err := issue(web, db)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := p.s.GetPreAuthCredential(ctx, p.net, key); err != nil || len(c.TagIDs) != 2 {
		t.Fatalf("key = %+v, %v", c, err)
	}
	wantErr(t, "delete a tag of a usable key", p.deleteTag(web, policyNow), store.ErrTagInUse)

	params := makeNodeNameEnrollmentParams(t, p.net, token, "tagged", 9, policyNow+1)
	res, err := p.s.EnrollNode(ctx, params)
	if err != nil || len(res.Node.TagIDs) != 2 || res.Node.Node.OwnerUserID != nil {
		t.Fatalf("enrolled = %+v, %v", res, err)
	}
	id := res.Node.Node.NodeID
	if n := p.node(id); !slices.Equal(n.TagIDs, res.Node.TagIDs) {
		t.Fatalf("stored tags %v, answered %v", n.TagIDs, res.Node.TagIDs)
	}
	wantErr(t, "delete a tag of a node", p.deleteTag(web, policyNow), store.ErrTagInUse)
	wantErr(t, "delete a free tag", p.deleteTag(idle, policyNow), nil)
	wantErr(t, "delete it again", p.deleteTag(idle, policyNow), store.ErrNotFound)

	// A removed node and a used key hold a tag no longer.
	wantErr(t, "remove the node", p.move(id, store.NodeStateRemoved), nil)
	wantErr(t, "delete the tag of a used key", p.deleteTag(web, policyNow), nil)

	// A key that ran out is not usable either.
	if _, _, err := issue(db); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "before the key ends", p.deleteTag(db, policyNow+3599), store.ErrTagInUse)
	wantErr(t, "after the key ended", p.deleteTag(db, policyNow+7200), nil)
}

// AB-13: a key counts until five minutes before its end, in every place, and
// the sweep then ends the node for good.
func TestAB13_ExpiryMarginAndSweep(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	p.allow(p.a, p.b)
	p.allow(p.b, p.a)
	end := p.node(p.a).ActiveKey.ExpiresAt
	last := end - store.KeyExpiryMarginSeconds - 1
	peers := func(now int64) int {
		t.Helper()
		in, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, p.b, now)
		if err != nil {
			t.Fatal(err)
		}
		return len(in.Peers)
	}
	if n := peers(last); n != 1 {
		t.Fatalf("%d peers one second before the margin", n)
	}
	if n := peers(last + 1); n != 0 {
		t.Fatalf("%d peers in the margin", n)
	}
	if n, err := p.s.ExpireNodes(ctx, last, 10); err != nil || n != 0 {
		t.Fatalf("sweep before the margin: %d, %v", n, err)
	}
	off := p.enroll(4, "off")
	wantErr(t, "disable a node", p.move(off, store.NodeStateDisabled), nil)
	before := p.changes()
	if n, err := p.s.ExpireNodes(ctx, last+1, 2); err != nil || n != 2 {
		t.Fatalf("a bounded sweep: %d, %v", n, err)
	}
	if n, err := p.s.ExpireNodes(ctx, last+1, 10); err != nil || n != 1 {
		t.Fatalf("the rest: %d, %v", n, err)
	}
	if n, err := p.s.ExpireNodes(ctx, last+1, 10); err != nil || n != 0 {
		t.Fatalf("nothing left: %d, %v", n, err)
	}
	if got := p.changes(); got != [3]int{before[0] + 3, before[1] + 3, before[2] + 3} {
		t.Fatalf("three expiries made %v after %v", got, before)
	}
	if e := p.lastAudit(); e.Actor != store.AuditActorKeyExpiry || e.Action != store.AuditActionNodeExpire {
		t.Fatalf("audit event %+v", e)
	}
	if n := countRows(t, p.s, `SELECT COUNT(*) FROM relay_revocations WHERE reason = 'node_expired'`); n != 3 {
		t.Fatalf("%d relay cutoffs, want 3", n)
	}
	// ADR-206: time does not turn a disable into a state that allows a new login.
	if n := p.node(off); n.Node.State != store.NodeStateDisabled {
		t.Fatalf("the disabled node is %s", n.Node.State)
	}
	for _, id := range []store.ID{p.a, p.b, p.c} {
		if n := p.node(id); n.Node.State != store.NodeStateExpired {
			t.Fatalf("state %s", n.Node.State)
		}
		// Only a new login leads back, also when the clock went back.
		wantErr(t, "enable an expired node", p.move(id, store.NodeStateActive), store.ErrInvalidTransition)
	}
}

func TestAB13_ForcedExpiryAndEnable(t *testing.T) {
	p := newPolicyNet(t)
	end := p.node(p.a).ActiveKey.ExpiresAt
	wantErr(t, "force the expiry", p.move(p.a, store.NodeStateExpired), nil)
	if got := p.node(p.a).ActiveKey.ExpiresAt; got != policyNow+20 || got >= end {
		t.Fatalf("the key still ends at %d", got)
	}
	wantErr(t, "expire twice", p.move(p.a, store.NodeStateExpired), store.ErrInvalidTransition)

	wantErr(t, "disable", p.move(p.b, store.NodeStateDisabled), nil)
	enable := func(now int64) error {
		_, err := p.s.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
			NetworkID: p.net, NodeID: p.b, ToState: store.NodeStateActive, NowUnix: now, Audit: testAudit("node.enable", "node", &p.b, now),
		})
		return err
	}
	wantErr(t, "enable in the margin", enable(end-store.KeyExpiryMarginSeconds), store.ErrInvalidTransition)
	wantErr(t, "enable before the margin", enable(end-store.KeyExpiryMarginSeconds-1), nil)
	wantErr(t, "disable again", p.move(p.b, store.NodeStateDisabled), nil)
	wantErr(t, "expire a disabled node", p.move(p.b, store.NodeStateExpired), nil)
}

// Selectors follow the owner, the role and the tags, each with a new revision.
func TestAB11_PolicyFollowsOwnersAndTags(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	alice := addUser(t, p.s, "alice", memberOf(p.net))
	web := p.tag("web")
	wantErr(t, "own a", p.own(p.a, alice), nil)
	if _, err := p.setTags(p.b, web); err != nil {
		t.Fatal(err)
	}
	p.mustPublish(policyText(echoRule("user:"+alice.String(), "tag:"+web.String()), ""))
	p.wantViews("published", ">b", "<a", "")

	step := func(what string, change func() error, a, b, c string) {
		t.Helper()
		before := p.changes()[2]
		wantErr(t, what, change(), nil)
		if p.changes()[2] <= before {
			t.Errorf("%s: the revision did not move", what)
		}
		p.wantViews(what, a, b, c)
	}
	binding := func() store.RoleBinding {
		t.Helper()
		page, err := p.s.ListRoleBindings(ctx, &p.net, store.PageRequest{})
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("bindings %+v, %v", page, err)
		}
		return page.Items[0]
	}
	setState := func(state store.UserState) func() error {
		return func() error {
			_, err := p.s.SetUserState(ctx, store.SetUserStateParams{UserID: alice, State: state, NowUnix: t0 + 9, Audit: auditOf(store.AuditActionUserUpdate)})
			return err
		}
	}
	step("tag c", func() error { _, err := p.setTags(p.c, web); return err }, ">b >c", "<a", "<a")
	step("untag b", func() error { _, err := p.setTags(p.b); return err }, ">c", "", "<a")
	step("disable the account", setState(store.UserStateDisabled), "", "", "")
	step("enable the account", setState(store.UserStateActive), ">c", "", "<a")
	step("take the role", func() error {
		return p.s.RevokeRole(ctx, store.RevokeRoleParams{BindingID: binding().BindingID, NowUnix: t0 + 9, Audit: auditOf("role.revoke")})
	}, "", "", "")
}

func TestAB14_DeletedAccountReleasesNodes(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	alice := addUser(t, p.s, "alice", memberOf(p.net))
	for _, id := range []store.ID{p.a, p.b} {
		wantErr(t, "own", p.own(id, alice), nil)
	}
	wantErr(t, "expire b", p.move(p.b, store.NodeStateExpired), nil)
	remove := func() error {
		_, err := p.s.SetUserState(ctx, store.SetUserStateParams{UserID: alice, State: store.UserStateDeleted, NowUnix: t0 + 50, Audit: auditOf("user.delete")})
		return err
	}
	for _, step := range []sqlite.FaultStep{sqlite.FaultRevisionBump, sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit} {
		before := p.changes()
		p.s.SetFaultHookForTesting(step)
		if err := remove(); !errors.Is(err, store.ErrStorage) {
			t.Fatalf("fault at %s: %v", step, err)
		}
		p.s.SetFaultHookForTesting("")
		if n := p.node(p.a); n.Node.State != store.NodeStateActive || n.Node.OwnerUserID == nil || p.changes() != before {
			t.Fatalf("fault at %s left a partial change", step)
		}
	}
	wantErr(t, "delete the account", remove(), nil)
	for id, want := range map[store.ID]store.NodeState{p.a: store.NodeStateDisabled, p.b: store.NodeStateExpired, p.c: store.NodeStateActive} {
		if n := p.node(id); n.Node.State != want || n.Node.OwnerUserID != nil {
			t.Errorf("node %+v, want state %s without an owner", n.Node, want)
		}
	}
	if n := countRows(t, p.s, `SELECT COUNT(*) FROM relay_revocations WHERE node_id = ? AND reason = 'node_disabled'`, p.a[:]); n != 1 {
		t.Errorf("%d relay cutoffs for the disabled node", n)
	}
}

// AB-15: a member has a few rights over own nodes, and none once a tag took
// the node away.
func TestAB15_MemberOwnNode(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	alice := signIn(t, p.s, "alice", 1, memberOf(p.net))
	admin := signIn(t, p.s, "admin", 2, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &p.net})
	wantErr(t, "own a", p.own(p.a, alice.id), nil)
	web := p.tag("web")

	may := func(who person, perm store.Permission, node store.ID) error {
		_, err := who.as(p.s, perm, store.Access{NetworkID: &p.net, NodeID: &node}).GetNode(ctx, p.net, node)
		return err
	}
	for perm, want := range map[store.Permission]error{
		store.PermNodeRead: nil, store.PermNodeRename: nil, store.PermNodeDisable: nil, store.PermNodeDelete: nil,
		store.PermNodeEnable: store.ErrForbidden, store.PermNodeExpire: store.ErrForbidden, store.PermNodeTag: store.ErrForbidden, store.PermNodeApprove: store.ErrForbidden,
	} {
		wantErr(t, "own node, "+string(perm), may(alice, perm, p.a), want)
		wantErr(t, "node of nobody, "+string(perm), may(alice, perm, p.b), store.ErrNotFound)
		wantErr(t, "admin, "+string(perm), may(admin, perm, p.b), nil)
	}
	list := func(who person, f store.NodeFilter) string {
		t.Helper()
		page, err := who.as(p.s, store.PermNodeRead, store.Access{NetworkID: &p.net}).FilterNodes(ctx, p.net, f, store.PageRequest{})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, n := range page.Items {
			names = append(names, n.Node.Name)
		}
		slices.Sort(names)
		return strings.Join(names, ",")
	}
	for _, tc := range []struct {
		who    person
		filter store.NodeFilter
		want   string
	}{
		{alice, store.NodeFilter{}, "a"}, {admin, store.NodeFilter{}, "a,b,c"},
		{admin, store.NodeFilter{OwnerID: &alice.id}, "a"}, {admin, store.NodeFilter{OwnerID: &admin.id}, ""},
		{admin, store.NodeFilter{State: store.NodeStateDisabled}, ""}, {admin, store.NodeFilter{State: store.NodeStateActive}, "a,b,c"},
	} {
		if got := list(tc.who, tc.filter); got != tc.want {
			t.Errorf("list with %+v = %q, want %q", tc.filter, got, tc.want)
		}
	}

	// An own node counts only together with a role in the network.
	bob := signIn(t, p.s, "bob", 3)
	wantErr(t, "own c", p.own(p.c, bob.id), nil)
	wantErr(t, "an owner without a role", may(bob, store.PermNodeRead, p.c), store.ErrNotFound)

	// A second permission of a request must hold as well.
	_, err := alice.as(p.s, store.PermNodeRename, store.Access{NetworkID: &p.net, NodeID: &p.a, Also: []store.Permission{store.PermNodeTag}}).SetNodeTags(ctx,
		store.SetNodeTagsParams{NetworkID: p.net, NodeID: p.a, TagIDs: []store.ID{web}, NowUnix: t0 + 1, Audit: testAudit("node.tags.set", "node", &p.a, t0+1)})
	wantErr(t, "a member tags the own node", err, store.ErrForbidden)

	if _, err := p.setTags(p.a, web); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "a former owner", may(alice, store.PermNodeRead, p.a), store.ErrNotFound)
	if got := list(alice, store.NodeFilter{}); got != "" {
		t.Errorf("a former owner still lists %q", got)
	}
	if got := list(admin, store.NodeFilter{TagID: &web}); got != "a" {
		t.Errorf("nodes with the tag: %q", got)
	}
}

// The rows of tags must not keep a removed node or an empty network from being
// deleted.
func TestSQLite_P308_PruneAndDeleteNetworkWithTags(t *testing.T) {
	ctx, p := context.Background(), newPolicyNet(t)
	web := p.tag("web")
	_, token, err := createTaggedCredential(t, p.s, p.net, policyNow, web)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, p.net, token, "tagged", 9, policyNow+1))
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, "remove the node", p.move(res.Node.Node.NodeID, store.NodeStateRemoved), nil)
	if n, err := p.s.PruneRemovedNodes(ctx, policyNow+91*24*3600, store.MaxMaintenanceBatchRows); err != nil || n == 0 {
		t.Fatalf("prune = %d, %v", n, err)
	}
	_, err = p.s.GetNode(ctx, p.net, res.Node.Node.NodeID)
	wantErr(t, "the pruned node", err, store.ErrNotFound)

	empty := addNetwork(t, p.s, "empty", "100.65.0.0/16", "fd00:b::/48")
	id := mustID(t)
	if _, err := p.s.CreateTag(ctx, store.CreateTagParams{TagID: id, NetworkID: empty, Name: "web", NowUnix: t0, Audit: testAudit("tag.create", "tag", &id, t0)}); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "delete a network with tags", p.s.DeleteNetwork(ctx, store.DeleteNetworkParams{NetworkID: empty, Audit: testAudit("network.delete", "network", &empty, t0)}), nil)
}
