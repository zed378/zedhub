package admin_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type tagCLI struct {
	db, pepper, node string
	network          store.ID
	opts             admin.Options
	repo             *sqlite.Store
}

func newTagCLI(t *testing.T) *tagCLI {
	t.Helper()
	db, opts := setupUserAdminDB(t, true)
	network, node := enrollNodeForRevokeTest(t, db, opts, "mesh", "server", 7)
	repo, err := sqlite.OpenExisting(t.Context(), sqlite.Config{Path: db})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	return &tagCLI{db: db, pepper: filepath.Join(filepath.Dir(filepath.Dir(db)), "secrets", "pepper.key"),
		network: network, node: node.String(), opts: optsAt(opts, opts.Now().Add(time.Minute)), repo: repo}
}

func (c *tagCLI) events(t *testing.T) []store.AuditEvent {
	t.Helper()
	page, err := c.repo.ListAuditEvents(t.Context(), nil, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil || page.NextCursor != "" {
		t.Fatalf("read audit history: %v", err)
	}
	return page.Items
}

func (c *tagCLI) run(t *testing.T, want int, action string, args ...string) (string, string) {
	t.Helper()
	before := c.events(t)
	var out, diag bytes.Buffer
	pos := 2
	if len(args) > 2 && !strings.HasPrefix(args[2], "-") {
		pos++
	}
	cmd := slices.Insert(append([]string{"admin"}, args...), pos+1, "--db", c.db)
	code := admin.RunWithOptions(t.Context(), cmd, &out, &diag, "test", c.opts)
	if code != want || (want == admin.ExitOK) != (diag.Len() == 0) || (want != admin.ExitOK && out.Len() != 0) {
		t.Fatalf("%s %s: exit %d, want %d; stdout %d bytes, stderr %d bytes", args[0], args[1], code, want, out.Len(), diag.Len())
	}
	if strings.Contains(diag.String(), "zhpa_") || strings.Contains(diag.String(), "canary") {
		t.Fatal("diagnostic exposed input")
	}
	after := c.events(t)
	if action == "" {
		if len(after) != len(before) {
			t.Fatalf("%s %s unexpectedly wrote an audit event", args[0], args[1])
		}
		return out.String(), ""
	}
	if len(after) != len(before)+1 {
		t.Fatalf("%s: got %d new audit events, want one", action, len(after)-len(before))
	}
	for _, e := range after {
		if slices.ContainsFunc(before, func(old store.AuditEvent) bool { return old.EventID == e.EventID }) {
			continue
		}
		kind, field := args[0], "id"
		if kind == "preauth-key" {
			kind = "preauth_credential"
			if args[1] == "create" {
				field = "credential_id"
			}
		}
		id, err := store.ParseID(parseField(out.String(), field))
		if err != nil || !bytes.Equal(e.TargetID, id[:]) || e.TargetType != kind || e.Action != action ||
			e.Actor != "host command: admin "+args[0]+" "+args[1] || e.Outcome != "success" || e.NetworkID == nil || *e.NetworkID != c.network {
			t.Fatalf("wrong audit event or output ID for %s", action)
		}
		if strings.Contains(e.MetadataJSON, "canary") || strings.Contains(e.MetadataJSON, "zhpa_") {
			t.Fatal("audit metadata exposed input")
		}
		return out.String(), e.MetadataJSON
	}
	t.Fatal("missing audit event")
	return "", ""
}

func (c *tagCLI) create(t *testing.T, name string) string {
	t.Helper()
	out, _ := c.run(t, admin.ExitOK, "tag.create", "tag", "create", name, "--network", "mesh")
	return parseField(out, "id")
}

func (c *tagCLI) user(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	cmd := append([]string{"admin", "user"}, args...)
	if admin.RunWithOptions(t.Context(), append(cmd, "--db", c.db), &out, &out, "test", optsWithStdin(c.opts, testPasswordA())) != admin.ExitOK {
		t.Fatalf("user %s failed", args[0])
	}
	return parseField(out.String(), "user_id")
}

func TestAdminTagLifecycle(t *testing.T) {
	c := newTagCLI(t)
	id := c.create(t, "canary-old")
	c.run(t, admin.ExitConflict, "", "tag", "create", "canary-old", "--network", "mesh")
	c.run(t, admin.ExitOK, "tag.rename", "tag", "rename", "canary-old", "--name", "canary-new", "--network", c.network.String())
	c.run(t, admin.ExitOK, "tag.rename", "tag", "rename", "--network", "mesh", "--name", "canary-final", id)
	out, _ := c.run(t, admin.ExitOK, "", "tag", "list", "--network", "mesh")
	if out != "id="+id+" name=canary-final created_at="+c.opts.Now().Format(time.RFC3339)+"\n" {
		t.Fatalf("unexpected tag list: %q", out)
	}
	c.run(t, admin.ExitOK, "tag.delete", "tag", "delete", "canary-final", "--network", "mesh")
	id = c.create(t, "canary-again")
	c.run(t, admin.ExitOK, "tag.delete", "tag", "delete", id, "--network", "mesh")
	if out, _ := c.run(t, admin.ExitOK, "", "tag", "list", "--network", c.network.String()); out != "" {
		t.Fatal("deleted tags still listed")
	}
}

func TestAdminNodeTagsAndOwner(t *testing.T) {
	c := newTagCLI(t)
	id := c.create(t, "canary-web")
	c.create(t, "canary-db")
	uid := c.user(t, "create", "--username", "operator", "--password-stdin")
	owner := func(code int, action, target string) string {
		t.Helper()
		out, _ := c.run(t, code, action, "node", "set-owner", c.node, "--user", target, "--network", "mesh")
		return out
	}
	checkNode := func(out, tags, ownerID string) {
		t.Helper()
		list, _ := c.run(t, admin.ExitOK, "", "node", "list", "--network", "mesh")
		get, _ := c.run(t, admin.ExitOK, "", "node", "get", c.node, "--network", c.network.String())
		for _, line := range []string{out, list, get} {
			if parseField(line, "id") != c.node || !strings.HasSuffix(line, " tags="+tags+" owner="+ownerID+"\n") {
				t.Fatalf("unexpected node tags or owner: %q", line)
			}
		}
	}
	owner(admin.ExitNotFound, "", "missing-canary")
	checkNode(owner(admin.ExitOK, "node.owner.set", "OPERATOR"), "none", uid)
	owner(admin.ExitConflict, "", uid)
	out, meta := c.run(t, admin.ExitOK, "node.tags.set", "node", "tag", c.node, "--network", "mesh", "--tags", id+",canary-db")
	checkNode(out, "canary-db,canary-web", "none")
	if !strings.Contains(meta, `"previousOwnerCleared":true`) {
		t.Fatal("missing owner removal in tag audit")
	}
	owner(admin.ExitConflict, "", uid)
	c.run(t, admin.ExitConflict, "", "tag", "delete", id, "--network", "mesh")
	c.run(t, admin.ExitOK, "", "node", "tag", c.node, "--tags", "canary-db,canary-web", "--network", "mesh")
	out, _ = c.run(t, admin.ExitOK, "node.tags.set", "node", "tag", "--network", "mesh", "--tags", id, c.node)
	checkNode(out, "canary-web", "none")
	out, _ = c.run(t, admin.ExitOK, "node.tags.set", "node", "tag", c.node, "--network", "mesh", "--tags", "")
	checkNode(out, "none", "none")
	c.run(t, admin.ExitOK, "tag.delete", "tag", "delete", id, "--network", "mesh")
	c.user(t, "disable", uid)
	owner(admin.ExitUsage, "", uid)
	c.user(t, "enable", uid)
	checkNode(owner(admin.ExitOK, "node.owner.set", uid), "none", uid)
}

func TestAdminNodeExpire(t *testing.T) {
	c := newTagCLI(t)
	out, _ := c.run(t, admin.ExitOK, store.AuditActionNodeExpire, "node", "expire", c.node, "--network", c.network.String())
	get, _ := c.run(t, admin.ExitOK, "", "node", "get", c.node, "--network", "mesh")
	if parseField(out, "state") != "expired" || parseField(get, "state") != "expired" || parseField(get, "key_expires_at") != c.opts.Now().Format(time.RFC3339) {
		t.Fatal("expiry did not persist the state and key cutoff")
	}
	c.run(t, admin.ExitConflict, "", "node", "expire", c.node, "--network", "mesh")
}

func TestAdminPreAuthTags(t *testing.T) {
	c := newTagCLI(t)
	web, db := c.create(t, "canary-web"), c.create(t, "canary-db")
	args := []string{"preauth-key", "create", "--network", "mesh", "--pepper-file", c.pepper}
	plain, meta := c.run(t, admin.ExitOK, "preauth_key.create", args...)
	want := fmt.Sprintf("credential_id=%s network_id=%s reusable=false expires_at=%s key=%s\n", parseField(plain, "credential_id"), c.network, c.opts.Now().Add(24*time.Hour).Format(time.RFC3339), parseField(plain, "key"))
	if plain != want || strings.Contains(meta, "tagIds") {
		t.Fatal("untagged issuance format changed")
	}
	out, meta := c.run(t, admin.ExitOK, "preauth_key.create", append(args, "--tags", web+",canary-db")...)
	var audit struct {
		TagIDs []string `json:"tagIds"`
	}
	if err := json.Unmarshal([]byte(meta), &audit); err != nil || len(audit.TagIDs) != 2 || !slices.Contains(audit.TagIDs, db) || !slices.Contains(audit.TagIDs, web) {
		t.Fatal("issuance audit must record both tag IDs")
	}
	c.run(t, admin.ExitConflict, "", "tag", "delete", "canary-db", "--network", "mesh")
	c.run(t, admin.ExitOK, "tag.rename", "tag", "rename", web, "--name", "canary-proxy", "--network", "mesh")
	list, _ := c.run(t, admin.ExitOK, "", "preauth-key", "list", "--network", c.network.String())
	if strings.Count(out, "zhpa_") != 1 || strings.Contains(list, "zhpa_") || strings.Count(list, " tags=none\n") != 2 || !strings.Contains(list, " tags=canary-db,canary-proxy\n") {
		t.Fatal("incorrect key delivery or tag listing")
	}
	c.run(t, admin.ExitOK, "preauth_key.revoke", "preauth-key", "revoke", parseField(out, "credential_id"), "--network", "mesh")
	c.run(t, admin.ExitOK, "tag.delete", "tag", "delete", "canary-db", "--network", "mesh")
}

func TestAB15AdminTagNetworkScope(t *testing.T) {
	c := newTagCLI(t)
	c.user(t, "create", "--username", "operator", "--password-stdin")
	for _, args := range [][]string{
		{"tag", "create", "web"}, {"tag", "list"}, {"tag", "rename", "web", "--name", "new"}, {"tag", "delete", "web"},
		{"node", "tag", c.node, "--tags", "web"}, {"node", "expire", c.node}, {"node", "set-owner", c.node, "--user", "operator"},
		{"preauth-key", "create", "--tags", "web", "--pepper-file", c.pepper}, {"preauth-key", "list"}, {"node", "get", c.node}, {"node", "list"},
	} {
		c.run(t, admin.ExitNotFound, "", append(args, "--network", "missing")...)
	}
	var buf bytes.Buffer
	if admin.RunWithOptions(t.Context(), []string{"admin", "network", "create", "--db", c.db, "--name", "other", "--ipv4-prefix", "10.81.0.0/24"}, &buf, &buf, "test", c.opts) != admin.ExitOK {
		t.Fatal("create second network failed")
	}
	other := *c
	var err error
	other.network, err = store.ParseID(parseField(buf.String(), "id"))
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := other.run(t, admin.ExitOK, "tag.create", "tag", "create", "foreign", "--network", "other")
	c.create(t, "local")
	for _, target := range []string{"missing-canary", "foreign", parseField(foreign, "id")} {
		c.run(t, admin.ExitNotFound, "", "tag", "rename", target, "--network", "mesh", "--name", "new")
		c.run(t, admin.ExitNotFound, "", "tag", "delete", target, "--network", "mesh")
		c.run(t, admin.ExitUsage, "", "preauth-key", "create", "--tags", "local,"+target, "--network", "mesh", "--pepper-file", c.pepper)
		c.run(t, admin.ExitUsage, "", "node", "tag", c.node, "--network", "mesh", "--tags", "local,"+target)
	}
	c.run(t, admin.ExitNotFound, "", "node", "expire", c.node, "--network", "other")
	c.run(t, admin.ExitNotFound, "", "node", "set-owner", c.node, "--network", "other", "--user", "operator")
	c.run(t, admin.ExitNotFound, "", "node", "tag", c.node, "--network", "other", "--tags", "")
}

func TestAB21AdminTagInvalidArguments(t *testing.T) {
	c := newTagCLI(t)
	c.create(t, "web")
	c.run(t, admin.ExitOK, "node.tags.set", "node", "tag", c.node, "--network", "mesh", "--tags", "web")
	for _, args := range [][]string{
		{"tag", "create", "INVALID-canary"}, {"tag", "rename", "web"}, {"tag", "list", "extra"}, {"tag", "delete"},
		{"node", "tag", c.node}, {"node", "set-owner", c.node}, {"node", "expire", "zhpa_canary"},
		{"preauth-key", "create", "--pepper-file", c.pepper, "--tags", ""},
	} {
		c.run(t, admin.ExitUsage, "", append(args, "--network", "mesh")...)
	}
	for _, value := range []string{" ", "WEB", "web,,web", "web,", ",web", "web,missing-canary", "web,zhpa_canary"} {
		c.run(t, admin.ExitUsage, "", "node", "tag", c.node, "--network", "mesh", "--tags", value)
		c.run(t, admin.ExitUsage, "", "preauth-key", "create", "--network", "mesh", "--pepper-file", c.pepper, "--tags", value)
	}
	list, _ := c.run(t, admin.ExitOK, "", "node", "list", "--network", "mesh")
	keys, _ := c.run(t, admin.ExitOK, "", "preauth-key", "list", "--network", "mesh")
	if parseField(list, "tags") != "web" || strings.Count(keys, "\n") != 1 {
		t.Fatal("invalid tags changed node or credential state")
	}
}

func TestAdminTagUsage(t *testing.T) {
	var out bytes.Buffer
	if admin.RunWithOptions(t.Context(), []string{"admin", "tag", "--help"}, &out, &out, "test", testOpts(0)) != admin.ExitOK {
		t.Fatal("tag help failed")
	}
	for _, command := range []string{"tag create", "tag list", "tag rename", "tag delete", "node tag", "node set-owner", "node expire", "--tags"} {
		if !strings.Contains(out.String(), command) {
			t.Errorf("missing %s in usage", command)
		}
	}
}
