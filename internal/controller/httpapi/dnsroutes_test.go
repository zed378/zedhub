package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/dnsconf"
)

func fullDNSRouteBody(count int, pretty bool) string {
	routes := make([]dnsconf.Route, 0, count)
	for i := range count {
		domain := fmt.Sprintf("r%02d.%s.%s.%s.%s.test", i,
			strings.Repeat("a", 60), strings.Repeat("b", 60),
			strings.Repeat("c", 60), strings.Repeat("d", 61))
		servers := []string{
			"[2001:db8:1111:2222:3333:4444:5555:6661]:10053",
			"[2001:db8:1111:2222:3333:4444:5555:6662]:10053",
			"[2001:db8:1111:2222:3333:4444:5555:6663]:10053",
			"[2001:db8:1111:2222:3333:4444:5555:6664]:10053",
		}
		routes = append(routes, dnsconf.Route{Domain: domain, Servers: servers})
	}
	payload := struct {
		Enabled     bool            `json:"enabled"`
		SplitRoutes []dnsconf.Route `json:"splitRoutes"`
	}{Enabled: true, SplitRoutes: routes}
	var (
		raw []byte
		err error
	)
	if pretty {
		raw, err = json.MarshalIndent(payload, "", "  ")
	} else {
		raw, err = json.Marshal(payload)
	}
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func TestAB15_NonOwnerCannotSetBaseDomain(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	f.addUser("auditor-a", f.grant(store.RoleNetworkAuditor, netA))
	f.addUser("member-a", f.grant(store.RoleMember, netA))
	f.addUser("nobody")
	adminA, _, _ := f.enroll("admin-a")
	auditorA := f.login("auditor-a")
	memberA := f.login("member-a")
	nobody := f.login("nobody")

	tag := owner.want(200, "GET", v1+"/dns/settings", "").header.Get("ETag")
	events := f.auditCount()
	body := `{"baseDomain":"office.internal"}`

	f.browser().want(401, "GET", v1+"/dns/settings", "")
	f.browser().want(401, "PUT", v1+"/dns/settings", body)
	for _, tc := range []struct {
		name string
		b    *browser
	}{
		{"network-admin", adminA},
		{"auditor", auditorA},
		{"member", memberA},
		{"nobody", nobody},
	} {
		tc.b.want(403, "GET", v1+"/dns/settings", "")
		tc.b.want(403, "PUT", v1+"/dns/settings", body)
		tc.b.copy("If-Match", tag).want(403, "PUT", v1+"/dns/settings", body)
	}
	if f.auditCount() != events {
		t.Fatal("a refused base domain call wrote an audit event")
	}
	if got := owner.want(200, "GET", v1+"/dns/settings", "").str("baseDomain"); got != dnsconf.DefaultBaseDomain {
		t.Fatalf("baseDomain = %q, want %q", got, dnsconf.DefaultBaseDomain)
	}
}

func TestAB15_DNSConfigCrossNetworkDenied(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	f.addUser("admin-b", f.grant(store.RoleNetworkAdmin, netB))
	adminB, _, _ := f.enroll("admin-b")

	id, _ := store.NewID()
	missing := id.String()
	tagA := owner.want(200, "GET", v1+"/networks/"+netA+"/dns", "").header.Get("ETag")
	events := f.auditCount()

	for _, tc := range []struct{ method, hidden, missing, body string }{
		{"GET", "/networks/" + netA + "/dns", "/networks/" + missing + "/dns", ""},
		{"PUT", "/networks/" + netA + "/dns", "/networks/" + missing + "/dns", `{"enabled":true,"splitRoutes":[]}`},
	} {
		a := adminB.copy("If-Match", tagA).want(404, tc.method, v1+tc.hidden, tc.body)
		b := adminB.copy("If-Match", tagA).want(404, tc.method, v1+tc.missing, tc.body)
		if fmt.Sprint(a.body, a.header) != fmt.Sprint(b.body, b.header) {
			t.Errorf("%s %s: cross-network 404 differs from missing 404", tc.method, tc.hidden)
		}
	}
	if f.auditCount() != events {
		t.Fatal("a cross-network DNS call wrote an audit event")
	}
	if got := owner.want(200, "GET", v1+"/networks/"+netA+"/dns", "").body["enabled"]; got != false {
		t.Fatalf("net-a dns enabled = %v, want false", got)
	}
}

func TestDNSRoutes_RoundTripAndUnchanged(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netBad := f.network(owner, "Net_One", "100.65.0.0/16")
	dnsPath := v1 + "/networks/" + netA + "/dns"
	badPath := v1 + "/networks/" + netBad + "/dns"
	settingsPath := v1 + "/dns/settings"

	// Node dnsLabel reflects dnsconf.ValidLabel without extra queries.
	validNode := f.node(owner, netA, "web-1", 1)
	invalidNode := f.node(owner, netA, "Web_1", 2)
	if r := owner.want(200, "GET", v1+"/networks/"+netA+"/nodes/"+validNode, ""); r.body["dnsLabel"] != "web-1" {
		t.Fatalf("valid node dnsLabel = %#v, want %q", r.body["dnsLabel"], "web-1")
	}
	if r := owner.want(200, "GET", v1+"/networks/"+netA+"/nodes/"+invalidNode, ""); r.body["dnsLabel"] != nil {
		t.Fatalf("invalid node dnsLabel = %#v, want nil", r.body["dnsLabel"])
	}
	items := owner.want(200, "GET", v1+"/networks/"+netA+"/nodes", "").body["items"].([]any)
	for _, raw := range items {
		item := raw.(map[string]any)
		label, hasKey := item["dnsLabel"]
		if !hasKey {
			t.Fatalf("node list item missing dnsLabel: %v", item)
		}
		if item["name"] == "web-1" && label != "web-1" {
			t.Fatalf("list valid node dnsLabel = %#v", label)
		}
		if item["name"] == "Web_1" && label != nil {
			t.Fatalf("list invalid node dnsLabel = %#v", label)
		}
	}

	// Fresh network DNS view: off, empty non-null splitRoutes, null updatedAt.
	initial := owner.want(200, "GET", dnsPath, "")
	tag := initial.header.Get("ETag")
	if tag == "" || initial.body["networkId"] != netA || initial.body["enabled"] != false ||
		initial.str("baseDomain") != dnsconf.DefaultBaseDomain ||
		initial.str("networkDomain") != "net-a."+dnsconf.DefaultBaseDomain {
		t.Fatalf("initial network DNS = %v, ETag=%q", initial.body, tag)
	}
	if routes, ok := initial.body["splitRoutes"].([]any); !ok || len(routes) != 0 {
		t.Fatalf("initial splitRoutes = %#v, want []", initial.body["splitRoutes"])
	}
	if u, ok := initial.body["updatedAt"]; !ok || u != nil {
		t.Fatalf("initial updatedAt = %#v, want null", u)
	}

	// Non-label network name gets null networkDomain and 409 when enabling.
	badGet := owner.want(200, "GET", badPath, "")
	if nd, ok := badGet.body["networkDomain"]; !ok || nd != nil {
		t.Fatalf("non-label networkDomain = %#v, want null", nd)
	}
	if r := owner.copy("If-Match", badGet.header.Get("ETag")).want(409, "PUT", badPath, `{"enabled":true,"splitRoutes":[]}`); r.str("type") != "urn:zedhub:problem:network-name-not-dns-label" {
		t.Fatalf("enable non-label network = %d %s", r.status, r.str("type"))
	} else if strings.Contains(r.str("detail"), "Net_One") {
		t.Fatal("problem detail leaked network name")
	}

	// Missing, malformed and stale If-Match are refused before changing state.
	owner.want(428, "PUT", dnsPath, `{"enabled":true,"splitRoutes":[]}`)
	owner.copy("If-Match", "bad").want(400, "PUT", dnsPath, `{"enabled":true,"splitRoutes":[]}`)
	f.now = f.now.Add(time.Second)

	// Unchanged PUT on fresh network does not write or audit.
	events := f.auditCount()
	unchanged := owner.copy("If-Match", tag).want(200, "PUT", dnsPath, `{"enabled":false,"splitRoutes":[]}`)
	if unchanged.header.Get("ETag") != tag || unchanged.body["updatedAt"] != nil || f.auditCount() != events {
		t.Fatalf("unchanged initial PUT wrote state: ETag=%q updatedAt=%v audits=%d->%d",
			unchanged.header.Get("ETag"), unchanged.body["updatedAt"], events, f.auditCount())
	}

	// Enable with unsorted routes and servers without :53; response is normalized.
	putBody := `{"enabled":true,"splitRoutes":[{"domain":"zeta.example","servers":["192.0.2.2","192.0.2.1:5353"]},{"domain":"alpha.example","servers":["198.51.100.7"]}]}`
	put := owner.copy("If-Match", tag).want(200, "PUT", dnsPath, putBody)
	nextTag := put.header.Get("ETag")
	if nextTag == "" || nextTag == tag || put.body["enabled"] != true || put.body["updatedAt"] == nil {
		t.Fatalf("put = %v, ETag=%q", put.body, nextTag)
	}
	gotRoutes := put.body["splitRoutes"].([]any)
	r0 := gotRoutes[0].(map[string]any)
	r1 := gotRoutes[1].(map[string]any)
	if r0["domain"] != "alpha.example" || fmt.Sprint(r0["servers"]) != "[198.51.100.7:53]" ||
		r1["domain"] != "zeta.example" || fmt.Sprint(r1["servers"]) != "[192.0.2.2:53 192.0.2.1:5353]" {
		t.Fatalf("normalized routes = %v", gotRoutes)
	}

	// Stale If-Match is refused with 412.
	owner.copy("If-Match", tag).want(412, "PUT", dnsPath, `{"enabled":false,"splitRoutes":[]}`)

	// Repeating PUT with equivalent unnormalized form is a no-op (no write, no audit).
	events = f.auditCount()
	again := owner.copy("If-Match", nextTag).want(200, "PUT", dnsPath, putBody)
	if again.header.Get("ETag") != nextTag || again.str("updatedAt") != put.str("updatedAt") || f.auditCount() != events {
		t.Fatalf("unchanged normalized PUT wrote state: audits %d->%d", events, f.auditCount())
	}

	// Settings GET / PUT round trip, preconditions, and unchanged PUT.
	sGet := owner.want(200, "GET", settingsPath, "")
	sTag := sGet.header.Get("ETag")
	if sTag == "" || sGet.str("baseDomain") != dnsconf.DefaultBaseDomain {
		t.Fatalf("initial settings = %v, ETag=%q", sGet.body, sTag)
	}
	if _, ok := sGet.body["updatedAt"]; !ok {
		t.Fatalf("settings missing updatedAt: %v", sGet.body)
	}
	owner.want(428, "PUT", settingsPath, `{"baseDomain":"office.internal"}`)
	owner.copy("If-Match", "bad").want(400, "PUT", settingsPath, `{"baseDomain":"office.internal"}`)

	f.now = f.now.Add(time.Second)
	sPut := owner.copy("If-Match", sTag).want(200, "PUT", settingsPath, `{"baseDomain":"office.internal"}`)
	sNextTag := sPut.header.Get("ETag")
	if sNextTag == "" || sNextTag == sTag || sPut.str("baseDomain") != "office.internal" || sPut.body["updatedAt"] == nil {
		t.Fatalf("settings PUT = %v, ETag=%q", sPut.body, sNextTag)
	}
	owner.copy("If-Match", sTag).want(412, "PUT", settingsPath, `{"baseDomain":"other.internal"}`)
	events = f.auditCount()
	if r := owner.copy("If-Match", sNextTag).want(200, "PUT", settingsPath, `{"baseDomain":"office.internal"}`); r.header.Get("ETag") != sNextTag || f.auditCount() != events {
		t.Fatalf("unchanged settings PUT wrote state: audits %d->%d", events, f.auditCount())
	}
	if got := owner.want(200, "GET", dnsPath, ""); got.str("baseDomain") != "office.internal" || got.str("networkDomain") != "net-a.office.internal" {
		t.Fatalf("network DNS after base domain change = %v", got.body)
	}

	// Verify audit actions and metadata (and no server addresses leaked).
	page, err := f.db.ListAuditEvents(context.Background(), nil, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	var sawNet, sawSettings bool
	for _, ev := range page.Items {
		if ev.Action == store.AuditActionNetworkDNSUpdate {
			sawNet = true
			if strings.Contains(ev.MetadataJSON, "192.0.2.2") || strings.Contains(ev.MetadataJSON, "198.51.100.7") {
				t.Fatalf("network DNS audit leaked server address: %s", ev.MetadataJSON)
			}
			for _, want := range []string{`"enabledBefore":false`, `"enabledAfter":true`, `"routeCountBefore":0`, `"routeCountAfter":2`} {
				if !strings.Contains(ev.MetadataJSON, want) {
					t.Errorf("network DNS audit missing %s: %s", want, ev.MetadataJSON)
				}
			}
		}
		if ev.Action == store.AuditActionDNSSettingsUpdate {
			sawSettings = true
			for _, want := range []string{`"baseDomainBefore":"zedhub.internal"`, `"baseDomainAfter":"office.internal"`} {
				if !strings.Contains(ev.MetadataJSON, want) {
					t.Errorf("DNS settings audit missing %s: %s", want, ev.MetadataJSON)
				}
			}
		}
	}
	if !sawNet || !sawSettings {
		t.Fatalf("missing audit events: network=%t settings=%t", sawNet, sawSettings)
	}
}

func TestDNSRoutes_ValidationAndConflicts(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netOff := f.network(owner, "net-off", "100.65.0.0/16")
	dnsPath := v1 + "/networks/" + netA + "/dns"
	offPath := v1 + "/networks/" + netOff + "/dns"
	settingsPath := v1 + "/dns/settings"

	tag := owner.want(200, "GET", dnsPath, "").header.Get("ETag")
	writer := owner.copy("If-Match", tag)
	const canary = "canary-domain.example"

	for _, body := range []string{
		`{}`,
		`{"enabled":true}`,
		`{"splitRoutes":[]}`,
		`{"enabled":null,"splitRoutes":[]}`,
		`{"enabled":true,"splitRoutes":null}`,
		`{"enabled":true,"splitRoutes":[],"extra":1}`,
		`{"enabled":true,"splitRoutes":[{"domain":"corp.example","servers":["192.0.2.1"],"extra":1}]}`,
		`{"enabled":true,"splitRoutes":[{"domain":"corp.example","servers":["192.0.2.1"]}],"enabled":false}`,
		`{"enabled":true,"splitRoutes":[{"domain":"` + canary + `","servers":["127.0.0.1"]}]}`,
		`{"enabled":true,"splitRoutes":[{"domain":"local","servers":["192.0.2.1"]}]}`,
		`{"enabled":true,"splitRoutes":[{"domain":"ns.example","servers":["ns.example"]}]}`,
		`{"enabled":true,"splitRoutes":[{"domain":"a.example","servers":[]}]}`,
		`{"enabled":true,"splitRoutes":[{"domain":"a.example","servers":["192.0.2.1","192.0.2.1"]}]}`,
		`{"enabled":true,"splitRoutes":[{"domain":"a.example","servers":["192.0.2.1"]},{"domain":"a.example","servers":["192.0.2.2"]}]}`,
		fullDNSRouteBody(dnsconf.MaxSplitRoutes+1, false),
	} {
		r := writer.want(400, "PUT", dnsPath, body)
		if strings.Contains(r.str("detail"), canary) {
			t.Fatal("error detail leaked canary input")
		}
	}

	// Overlapping split route with base domain is 409 dns-route-conflict.
	for _, domain := range []string{dnsconf.DefaultBaseDomain, "sub." + dnsconf.DefaultBaseDomain, "internal"} {
		body := fmt.Sprintf(`{"enabled":true,"splitRoutes":[{"domain":%q,"servers":["192.0.2.1"]}]}`, domain)
		if domain == "internal" {
			// Single-label domain is invalid before overlap check.
			writer.want(400, "PUT", dnsPath, body)
			continue
		}
		r := writer.want(409, "PUT", dnsPath, body)
		if r.str("type") != "urn:zedhub:problem:dns-route-conflict" || strings.Contains(r.str("detail"), domain) {
			t.Fatalf("overlap %s = %d %s %q", domain, r.status, r.str("type"), r.str("detail"))
		}
	}

	// 32 full routes fit in both compact and pretty-printed JSON.
	full := writer.want(200, "PUT", dnsPath, fullDNSRouteBody(dnsconf.MaxSplitRoutes, true))
	if got := full.body["splitRoutes"].([]any); len(got) != dnsconf.MaxSplitRoutes {
		t.Fatalf("stored %d routes, want %d", len(got), dnsconf.MaxSplitRoutes)
	}

	// Store a route on a disabled network; changing base domain to overlap it returns 409.
	offTag := owner.want(200, "GET", offPath, "").header.Get("ETag")
	owner.copy("If-Match", offTag).want(200, "PUT", offPath, `{"enabled":false,"splitRoutes":[{"domain":"corp.office.internal","servers":["192.0.2.9"]}]}`)

	sTag := owner.want(200, "GET", settingsPath, "").header.Get("ETag")
	sWriter := owner.copy("If-Match", sTag)
	for _, body := range []string{
		`{}`,
		`{"baseDomain":null}`,
		`{"baseDomain":"office.internal","extra":1}`,
		`{"baseDomain":"bad"}`,
		`{"baseDomain":"UPPER.internal"}`,
		`{"baseDomain":"host.local"}`,
		`{"baseDomain":"192.0.2.1"}`,
	} {
		sWriter.want(400, "PUT", settingsPath, body)
	}
	if r := sWriter.want(409, "PUT", settingsPath, `{"baseDomain":"office.internal"}`); r.str("type") != "urn:zedhub:problem:dns-route-conflict" {
		t.Fatalf("base domain conflict = %d %s", r.status, r.str("type"))
	}

	for err, want := range map[error]int{
		store.ErrNotDNSLabel:         409,
		dnsconf.ErrRouteConflict:     409,
		dnsconf.ErrInvalidBaseDomain: 400,
		dnsconf.ErrInvalidRoute:      400,
		dnsconf.ErrTooManyRoutes:     400,
	} {
		if got := httpapi.StatusOf(err); got != want {
			t.Errorf("StatusOf(%v) = %d, want %d", err, got, want)
		}
	}
}
