package admin_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/dnsconf"
)

func (c *tagCLI) runDNS(t *testing.T, want int, action string, args ...string) (string, string) {
	t.Helper()
	before := c.events(t)
	var out, diag bytes.Buffer
	cmd := append([]string{"admin", "dns", args[0], "--db", c.db}, args[1:]...)
	code := admin.RunWithOptions(t.Context(), cmd, &out, &diag, "test", c.opts)
	if code != want || (want == admin.ExitOK) != (diag.Len() == 0) || (want != admin.ExitOK && out.Len() != 0) {
		t.Fatalf("dns %s: exit %d, want %d; stdout=%q stderr=%q", args[0], code, want, out.String(), diag.String())
	}
	if strings.Contains(diag.String(), "canary") || strings.Contains(diag.String(), "192.0.2.") {
		t.Fatalf("dns %s diagnostic exposed input: %q", args[0], diag.String())
	}
	after := c.events(t)
	if action == "" {
		if len(after) != len(before) {
			t.Fatalf("dns %s unexpectedly wrote an audit event", args[0])
		}
		return out.String(), ""
	}
	if len(after) != len(before)+1 {
		t.Fatalf("dns %s: got %d new audit events, want 1", args[0], len(after)-len(before))
	}
	for _, e := range after {
		if slices.ContainsFunc(before, func(old store.AuditEvent) bool { return old.EventID == e.EventID }) {
			continue
		}
		if e.Action != action || e.Actor != "host command: admin dns "+args[0] || e.Outcome != "success" {
			t.Fatalf("unexpected audit event for dns %s: %+v", args[0], e)
		}
		if strings.Contains(e.MetadataJSON, "192.0.2.") || strings.Contains(e.MetadataJSON, "198.51.100.") {
			t.Fatalf("dns %s audit leaked server address: %s", args[0], e.MetadataJSON)
		}
		return out.String(), e.MetadataJSON
	}
	t.Fatal("missing audit event")
	return "", ""
}

func TestAdminDNS_LifecycleAndAudit(t *testing.T) {
	c := newTagCLI(t)

	out, _ := c.runDNS(t, admin.ExitOK, "", "get", "--network", "mesh")
	if parseField(out, "network_id") != c.network.String() || parseField(out, "enabled") != "false" ||
		parseField(out, "base_domain") != dnsconf.DefaultBaseDomain ||
		parseField(out, "network_domain") != "mesh."+dnsconf.DefaultBaseDomain ||
		parseField(out, "split_routes") != "none" || parseField(out, "updated_at") != "never" {
		t.Fatalf("initial dns get = %q", out)
	}

	out, meta := c.runDNS(t, admin.ExitOK, store.AuditActionNetworkDNSUpdate, "set", "--network", "mesh", "--enable")
	if parseField(out, "enabled") != "true" || parseField(out, "updated_at") != c.opts.Now().Format(time.RFC3339) {
		t.Fatalf("dns enable = %q", out)
	}
	if !strings.Contains(meta, `"enabledBefore":false`) || !strings.Contains(meta, `"enabledAfter":true`) {
		t.Fatalf("unexpected enable audit metadata: %s", meta)
	}

	c.opts = optsAt(c.opts, c.opts.Now().Add(time.Second))
	out, meta = c.runDNS(t, admin.ExitOK, store.AuditActionNetworkDNSUpdate, "set", "--network", c.network.String(),
		"--route", "corp.example=192.0.2.1,192.0.2.2", "--route", "b.example=198.51.100.5:5353")
	if parseField(out, "split_routes") != "b.example=198.51.100.5:5353;corp.example=192.0.2.1:53,192.0.2.2:53" {
		t.Fatalf("normalized split_routes = %q", out)
	}
	if !strings.Contains(meta, `"routeCountBefore":0`) || !strings.Contains(meta, `"routeCountAfter":2`) {
		t.Fatalf("unexpected route audit metadata: %s", meta)
	}

	// Disable keeps existing routes.
	out, _ = c.runDNS(t, admin.ExitOK, store.AuditActionNetworkDNSUpdate, "set", "--network", "mesh", "--disable")
	if parseField(out, "enabled") != "false" || !strings.Contains(out, "b.example=198.51.100.5:5353") {
		t.Fatalf("dns disable dropped routes: %q", out)
	}

	// --route replaces the whole list.
	out, _ = c.runDNS(t, admin.ExitOK, store.AuditActionNetworkDNSUpdate, "set", "--network", "mesh", "--enable", "--route", "a.example=203.0.113.1")
	if parseField(out, "enabled") != "true" || parseField(out, "split_routes") != "a.example=203.0.113.1:53" {
		t.Fatalf("dns replace routes = %q", out)
	}

	// Unchanged normalized set writes no audit event.
	c.runDNS(t, admin.ExitOK, "", "set", "--network", "mesh", "--enable", "--route", "a.example=203.0.113.1:53")

	// --clear-routes empties the list.
	out, meta = c.runDNS(t, admin.ExitOK, store.AuditActionNetworkDNSUpdate, "set", "--network", "mesh", "--clear-routes")
	if parseField(out, "split_routes") != "none" || !strings.Contains(meta, `"routeCountBefore":1`) || !strings.Contains(meta, `"routeCountAfter":0`) {
		t.Fatalf("dns clear-routes = %q meta=%s", out, meta)
	}

	// Base domain round trip and unchanged no-op.
	out, _ = c.runDNS(t, admin.ExitOK, "", "get-base-domain")
	if parseField(out, "base_domain") != dnsconf.DefaultBaseDomain {
		t.Fatalf("initial base domain = %q", out)
	}
	out, meta = c.runDNS(t, admin.ExitOK, store.AuditActionDNSSettingsUpdate, "set-base-domain", "--domain", "office.internal")
	if parseField(out, "base_domain") != "office.internal" || !strings.Contains(meta, `"baseDomainBefore":"zedhub.internal"`) || !strings.Contains(meta, `"baseDomainAfter":"office.internal"`) {
		t.Fatalf("set-base-domain = %q meta=%s", out, meta)
	}
	c.runDNS(t, admin.ExitOK, "", "set-base-domain", "--domain", "office.internal")

	out, _ = c.runDNS(t, admin.ExitOK, "", "get", "--network", "mesh")
	if parseField(out, "base_domain") != "office.internal" || parseField(out, "network_domain") != "mesh.office.internal" {
		t.Fatalf("dns get after base domain update = %q", out)
	}
}

func TestAdminDNS_ConflictsErrorsAndUsage(t *testing.T) {
	c := newTagCLI(t)

	var buf bytes.Buffer
	if admin.RunWithOptions(t.Context(), []string{"admin", "network", "create", "--db", c.db, "--name", "Bad_Name", "--ipv4-prefix", "10.82.0.0/24"}, &buf, &buf, "test", c.opts) != admin.ExitOK {
		t.Fatal("create non-label network failed")
	}

	// Non-label network shows none and refuses --enable.
	out, _ := c.runDNS(t, admin.ExitOK, "", "get", "--network", "Bad_Name")
	if parseField(out, "network_domain") != "none" {
		t.Fatalf("non-label network_domain = %q", out)
	}
	c.runDNS(t, admin.ExitConflict, "", "set", "--network", "Bad_Name", "--enable")

	// Route conflict and base domain conflict against a disabled network's route.
	c.runDNS(t, admin.ExitConflict, "", "set", "--network", "mesh", "--route", dnsconf.DefaultBaseDomain+"=192.0.2.1")
	c.runDNS(t, admin.ExitOK, store.AuditActionNetworkDNSUpdate, "set", "--network", "Bad_Name", "--route", "corp.office.internal=192.0.2.1")
	c.runDNS(t, admin.ExitConflict, "", "set-base-domain", "--domain", "office.internal")

	// Invalid arguments and mutually exclusive flags.
	for _, args := range [][]string{
		{"set", "--network", "mesh"},
		{"set", "--network", "mesh", "--enable", "--disable"},
		{"set", "--network", "mesh", "--enable=false"},
		{"set", "--network", "mesh", "--disable=false"},
		{"set", "--network", "mesh", "--clear-routes=false"},
		{"set", "--network", "mesh", "--route", "a.example=192.0.2.1", "--clear-routes"},
		{"set", "--network", "mesh", "--route", "canary-no-equals"},
		{"set", "--network", "mesh", "--route", "=192.0.2.1"},
		{"set", "--network", "mesh", "--route", "canary.example="},
		{"set", "--network", "mesh", "--route", "canary.example=127.0.0.1"},
		{"set", "--network", "mesh", "--route", "canary.example=192.0.2.1,"},
		{"set-base-domain"},
		{"set-base-domain", "--domain", "local"},
		{"set-base-domain", "--domain", "CANARY.internal"},
		{"get-base-domain", "extra"},
	} {
		c.runDNS(t, admin.ExitUsage, "", args...)
	}

	tooMany := []string{"set", "--network", "mesh"}
	for i := range dnsconf.MaxSplitRoutes + 1 {
		tooMany = append(tooMany, "--route", fmt.Sprintf("r%02d.example=192.0.2.1", i))
	}
	c.runDNS(t, admin.ExitUsage, "", tooMany...)

	c.runDNS(t, admin.ExitNotFound, "", "get", "--network", "missing")
	c.runDNS(t, admin.ExitNotFound, "", "set", "--network", "missing", "--enable")

	// Non-root caller denied on all DNS commands.
	nonRoot := testOpts(1000)
	for _, args := range [][]string{
		{"admin", "dns", "get", "--db", c.db, "--network", "mesh"},
		{"admin", "dns", "set", "--db", c.db, "--network", "mesh", "--enable"},
		{"admin", "dns", "get-base-domain", "--db", c.db},
		{"admin", "dns", "set-base-domain", "--db", c.db, "--domain", "other.internal"},
	} {
		var o, e bytes.Buffer
		if code := admin.RunWithOptions(t.Context(), args, &o, &e, "test", nonRoot); code != admin.ExitDenied {
			t.Fatalf("non-root %v exit=%d want=%d", args, code, admin.ExitDenied)
		}
	}

	for _, args := range [][]string{{"admin", "--help"}, {"admin", "dns", "--help"}} {
		var help bytes.Buffer
		if admin.RunWithOptions(t.Context(), args, &help, &help, "test", testOpts(0)) != admin.ExitOK {
			t.Fatalf("%v failed", args)
		}
		for _, want := range []string{"get", "set", "get-base-domain", "set-base-domain"} {
			if !strings.Contains(help.String(), want) {
				t.Errorf("%v missing %q in usage", args, want)
			}
		}
	}
}
