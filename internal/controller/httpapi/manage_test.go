package httpapi_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
)

const v1 = "/api/v1"

// copy gives a browser with own cookies and headers, for parallel requests.
func (b *browser) copy(headers ...string) *browser {
	c := &browser{f: b.f, cookies: maps.Clone(b.cookies), csrf: b.csrf, header: http.Header{}}
	for i := 0; i < len(headers); i += 2 {
		c.header.Add(headers[i], headers[i+1])
	}
	return c
}

func (f *fixture) login(name string) *browser {
	f.t.Helper()
	b := f.browser()
	if r := b.want(200, "POST", v1+"/auth/login", loginBody(name, goodPass)); r.str("status") != "authenticated" {
		f.t.Fatalf("login of %s: %s", name, r.str("status"))
	}
	return b
}

func (f *fixture) auditCount() int {
	f.t.Helper()
	n, req := 0, store.PageRequest{Limit: store.MaxPageLimit}
	for {
		page, err := f.db.ListAuditEvents(context.Background(), nil, req)
		if err != nil {
			f.t.Fatal(err)
		}
		n += len(page.Items)
		if page.NextCursor == "" {
			return n
		}
		req.Cursor = page.NextCursor
	}
}

func (f *fixture) network(b *browser, name, prefix string) string {
	f.t.Helper()
	return b.want(201, "POST", v1+"/networks", fmt.Sprintf(`{"name":%q,"ipv4Prefix":%q}`, name, prefix)).str("networkId")
}

func (f *fixture) grant(role store.Role, networkID string) store.RoleGrant {
	f.t.Helper()
	id, err := store.ParseID(networkID)
	if err != nil {
		f.t.Fatal(err)
	}
	return store.RoleGrant{Role: role, NetworkID: &id}
}

// node enrolls a node with a key from the API, as an agent does.
func (f *fixture) node(b *browser, networkID, name string, seed byte) string {
	f.t.Helper()
	secret := b.want(201, "POST", v1+"/networks/"+networkID+"/preauth-keys", `{"expiresInSeconds":600}`).str("secret")
	netID, _ := store.ParseID(networkID)
	res, err := f.db.EnrollNode(context.Background(), store.EnrollNodeParams{
		NetworkID: netID, ClientOpID: []byte{seed, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, NodeName: name,
		MachinePubKey: [32]byte{seed, 1}, NodePubKey: [32]byte{seed, 2}, PresentedToken: []byte(secret), Pepper: [32]byte{7},
		AllocateIPs: ipam.AllocateLowestFree, NowUnix: f.now.Unix(), RetryRetention: 3600,
		Audit: store.AuditInput{Actor: "test", Action: "node.enroll", TargetType: "node", Outcome: "success", OccurredAt: f.now.Unix()},
	})
	if err != nil {
		f.t.Fatalf("enroll with an issued key: %v", err)
	}
	return res.Node.Node.NodeID.String()
}

func relayBody(name string) string {
	pub := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	return fmt.Sprintf(`{"name":%q,"hostname":"relay.example.test","tlsServerName":"relay.example.test","tcpPort":443,"udpStunPort":3478,"ipv4Addr":"192.0.2.7","identityPubKey":%q}`, name, pub)
}

// TestAB15_RBACRouteMatrix holds the expected answer of every route for every
// role, written down apart from the code. Requests that are allowed end in a
// later error where possible, so that the table can use one state.
func TestAB15_RBACRouteMatrix(t *testing.T) { routeMatrix(t, false) }

// TestAB16_TokenRouteMatrix sends the same requests with an API token of each
// caller that has every scope the caller can give away. The answers must be those
// of the session, except where a token is never enough.
func TestAB16_TokenRouteMatrix(t *testing.T) { routeMatrix(t, true) }

func routeMatrix(t *testing.T, byToken bool) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, ownerTOTP, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	f.addUser("admin-b", f.grant(store.RoleNetworkAdmin, netB))
	f.addUser("auditor-a", f.grant(store.RoleNetworkAuditor, netA))
	f.addUser("nobody")
	memberID := f.addUser("member-a", f.grant(store.RoleMember, netA)).String()
	adminA, totpA, _ := f.enroll("admin-a")
	adminB, totpB, _ := f.enroll("admin-b")
	tokens := map[string]*browser{}
	if byToken {
		tokens["admin of A"] = f.bearer(f.token(adminA, totpA, "", adminScopes...))
		tokens["admin of B"] = f.bearer(f.token(adminB, totpB, "", adminScopes...))
		tokens["member"] = f.bearer(f.token(f.login("member-a"), "", "", "network:read", "node:read", "node:update", "node:delete"))
		tokens["auditor"] = f.bearer(f.token(f.login("auditor-a"), "", "", auditorScopes...))
		tokens["owner"] = f.bearer(f.token(owner, ownerTOTP, "", store.DelegableScopes()...))
	}
	node := f.node(owner, netA, "node-1", 1)
	nodeID, _ := store.ParseID(node)
	netAID, _ := store.ParseID(netA)
	if _, err := f.db.SetAdvertisedRoutes(context.Background(), netAID, nodeID, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	route := owner.want(200, "GET", v1+"/networks/"+netA+"/routes", "").body["items"].([]any)[0].(map[string]any)["routeId"].(string)
	if err := f.db.SetExitOffer(context.Background(), netAID, nodeID, true, false, f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	exit := owner.want(200, "GET", v1+"/networks/"+netA+"/exits", "").body["items"].([]any)[0].(map[string]any)["exitId"].(string)
	key := owner.want(201, "POST", v1+"/networks/"+netA+"/preauth-keys", `{"expiresInSeconds":60}`).str("credentialId")
	relay := owner.want(201, "POST", v1+"/relays", relayBody("relay-1")).str("relayId")
	tag := owner.want(201, "POST", v1+"/networks/"+netA+"/tags", `{"name":"web"}`).str("tagId")
	binding := ""
	for _, item := range owner.want(200, "GET", v1+"/role-bindings?networkId="+netA, "").body["items"].([]any) {
		if b := item.(map[string]any); b["userId"] == memberID {
			binding = b["bindingId"].(string)
		}
	}

	callers := []struct {
		name string
		b    *browser
	}{
		{"nobody", f.login("nobody")}, {"admin of B", adminB}, {"member", f.login("member-a")},
		{"auditor", f.login("auditor-a")}, {"admin of A", adminA}, {"owner", owner},
	}
	foreign := mustID(t).String()
	fill := strings.NewReplacer("{token}", foreign, "{net}", netA, "{node}", node, "{route}", route, "{exit}", exit, "{key}", key, "{user}", memberID, "{binding}", binding, "{relay}", relay, "{tag}", tag)
	matrix := []struct {
		route, body string
		want        [6]int // in the order of callers
	}{
		{"POST /enrollments/lookup", `{"userCode":"2345-6789"}`, [6]int{404, 404, 404, 404, 404, 404}},
		{"POST /enrollments/confirm", `{"userCode":"2345-6789","machineFingerprint":"0000-0000-0000-0000-0000-0000-0000-0000"}`, [6]int{404, 404, 404, 404, 404, 404}},
		{"GET /networks", "", [6]int{403, 200, 200, 200, 200, 200}},
		{"POST /networks", `{"name":"net-a","ipv4Prefix":"100.66.0.0/16"}`, [6]int{403, 403, 403, 403, 403, 409}},
		{"GET /networks/{net}", "", [6]int{404, 404, 200, 200, 200, 200}},
		{"PATCH /networks/{net}", `{"name":"other"}`, [6]int{404, 404, 403, 403, 428, 428}},
		{"DELETE /networks/{net}", "", [6]int{404, 404, 403, 403, 403, 428}},
		{"GET /networks/{net}/dns", "", [6]int{404, 404, 200, 200, 200, 200}},
		{"PUT /networks/{net}/dns", `{"enabled":false,"splitRoutes":[]}`, [6]int{404, 404, 403, 403, 428, 428}},
		{"GET /dns/settings", "", [6]int{403, 403, 403, 403, 403, 200}},
		{"PUT /dns/settings", `{"baseDomain":"example.internal"}`, [6]int{403, 403, 403, 403, 403, 428}},
		{"GET /networks/{net}/nodes", "", [6]int{404, 404, 200, 200, 200, 200}},
		{"GET /networks/{net}/nodes/{node}", "", [6]int{404, 404, 404, 200, 200, 200}},
		{"GET /networks/{net}/routes", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"GET /networks/{net}/routes/{route}", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"POST /networks/{net}/routes/{route}/approve", "", [6]int{404, 404, 403, 403, 200, 200}},
		{"POST /networks/{net}/routes/{route}/revoke", "", [6]int{404, 404, 403, 403, 200, 200}},
		{"GET /networks/{net}/exits", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"GET /networks/{net}/exits/{exit}", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"POST /networks/{net}/exits/{exit}/approve", "", [6]int{404, 404, 403, 403, 200, 200}},
		{"POST /networks/{net}/exits/{exit}/revoke", "", [6]int{404, 404, 403, 403, 200, 200}},
		{"PATCH /networks/{net}/nodes/{node}", `{"name":""}`, [6]int{404, 404, 404, 403, 400, 400}},
		{"POST /networks/{net}/nodes/{node}/enable", "", [6]int{404, 404, 404, 403, 409, 409}},
		{"PATCH /networks/{net}/nodes/{node}", `{"tagIds":["` + tag + `","x"]}`, [6]int{404, 404, 404, 403, 400, 400}},
		{"POST /networks/{net}/nodes/{node}/disable", "", [6]int{404, 404, 404, 403, 200, 409}},
		{"POST /networks/{net}/nodes/{node}/expire", "", [6]int{404, 404, 404, 403, 200, 409}},
		{"POST /networks/{net}/nodes/{node}/approve", "", [6]int{404, 404, 403, 403, 404, 404}},
		{"POST /networks/{net}/nodes/{node}/reject", "", [6]int{404, 404, 403, 403, 404, 404}},
		{"DELETE /networks/{net}/nodes/{node}", "", [6]int{404, 404, 404, 403, 204, 409}},
		{"GET /networks/{net}/tags", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"POST /networks/{net}/tags", `{"name":"web"}`, [6]int{404, 404, 403, 403, 409, 409}},
		{"GET /networks/{net}/tags/{tag}", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"PATCH /networks/{net}/tags/{tag}", `{"name":"x"}`, [6]int{404, 404, 403, 403, 428, 428}},
		{"DELETE /networks/{net}/tags/{tag}", "", [6]int{404, 404, 403, 403, 428, 428}},
		{"GET /networks/{net}/preauth-keys", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"POST /networks/{net}/preauth-keys", `{"expiresInSeconds":0}`, [6]int{404, 404, 403, 403, 400, 400}},
		{"DELETE /networks/{net}/preauth-keys/{key}", "", [6]int{404, 404, 403, 403, 204, 204}},
		{"GET /networks/{net}/policy", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"PUT /networks/{net}/policy", `{}`, [6]int{404, 404, 403, 403, 428, 428}},
		{"POST /networks/{net}/policy/validate", `{}`, [6]int{404, 404, 403, 422, 422, 422}},
		{"GET /networks/{net}/policy/revisions", "", [6]int{404, 404, 403, 200, 200, 200}},
		{"GET /users", "", [6]int{403, 200, 403, 200, 200, 200}},
		{"POST /users", `{"username":"nobody","password":"` + newPass + `"}`, [6]int{403, 403, 403, 403, 403, 409}},
		{"GET /users/{user}", "", [6]int{403, 404, 403, 200, 200, 200}},
		{"PATCH /users/{user}", `{"displayName":"x"}`, [6]int{403, 403, 403, 403, 403, 428}},
		{"DELETE /users/{user}", "", [6]int{403, 403, 403, 403, 403, 428}},
		{"GET /role-bindings", "", [6]int{403, 200, 403, 200, 200, 200}},
		{"POST /role-bindings", `{"userId":"` + memberID + `","role":"member","networkId":"` + netA + `"}`, [6]int{404, 404, 403, 403, 409, 409}},
		{"DELETE /role-bindings/{binding}", "", [6]int{403, 404, 403, 403, 428, 428}},
		{"GET /relays", "", [6]int{403, 200, 403, 200, 200, 200}},
		{"POST /relays", relayBody("relay-1"), [6]int{403, 403, 403, 403, 403, 409}},
		{"PATCH /relays/{relay}", `{"enabled":false}`, [6]int{403, 403, 403, 403, 403, 428}},
		{"DELETE /relays/{relay}", "", [6]int{403, 403, 403, 403, 403, 428}},
		{"GET /audit-events", "", [6]int{403, 200, 403, 200, 200, 200}},
		{"GET /api-tokens", "", [6]int{403, 200, 200, 200, 200, 200}},
		{"POST /api-tokens", `{"name":"ci","scopes":["token:manage"]}`, [6]int{400, 400, 400, 400, 400, 400}},
		{"GET /api-tokens/{token}", "", [6]int{403, 404, 404, 404, 404, 404}},
		{"DELETE /api-tokens/{token}", "", [6]int{403, 404, 404, 404, 404, 404}},
		{"GET /health", "", [6]int{403, 403, 403, 403, 403, 200}},
	}

	if byToken {
		for i := range callers {
			// The account without a role can give nothing away, so it has no token.
			if b := tokens[callers[i].name]; b != nil {
				callers[i].b = b
			}
		}
	}

	member := callers[2].b
	if n := len(member.want(200, "GET", v1+"/networks/"+netA+"/nodes", "").body["items"].([]any)); n != 0 {
		t.Fatalf("a member sees %d nodes of others", n)
	}
	if n := len(callers[3].b.want(200, "GET", v1+"/networks/"+netA+"/nodes", "").body["items"].([]any)); n != 1 {
		t.Fatalf("an auditor sees %d nodes, want 1", n)
	}
	for i, c := range callers {
		want := 200
		if i < 2 {
			want = 404
		}
		c.b.want(want, "GET", v1+"/networks/"+netA+"/nodes?state=pending", "")
	}
	covered := []string{}
	for _, tc := range matrix {
		if !slices.Contains(covered, tc.route) {
			covered = append(covered, tc.route)
		}
		method, path, _ := strings.Cut(fill.Replace(tc.route), " ")
		f.browser().want(401, method, v1+path, tc.body)
		for i, c := range callers {
			before := f.auditCount()
			r := c.b.do(method, v1+path, tc.body)
			want := tc.want[i]
			if byToken && i > 0 {
				want = tokenStatus(tc.route, want)
			}
			if r.status != want {
				t.Errorf("%s as %s = %d %s, want %d", tc.route, c.name, r.status, r.str("type"), want)
			}
			if r.status >= 400 && f.auditCount() != before {
				t.Errorf("%s as %s: a refused request wrote an audit event", tc.route, c.name)
			}
		}
	}
	self := []string{"POST /auth/login", "POST /auth/totp", "POST /auth/enroll", "POST /auth/enroll/confirm", "POST /auth/logout",
		"GET /me", "POST /me/password", "POST /me/totp", "POST /me/totp/confirm", "POST /me/recovery-codes"}
	want, got := append(covered, self...), f.api.(*httpapi.API).Routes()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("the table does not match the routes:\n got %q\nwant %q", got, want)
	}

	if byToken {
		return
	}
	// Every change needs the CSRF token and the origin, whatever the roles are.
	for _, tc := range matrix {
		method, path, _ := strings.Cut(fill.Replace(tc.route), " ")
		if method == "GET" {
			continue
		}
		noToken := owner.copy()
		noToken.csrf = ""
		if r := noToken.do(method, v1+path, tc.body); r.str("type") != "urn:zedhub:problem:csrf-rejected" {
			t.Errorf("%s without a CSRF token = %d %s", tc.route, r.status, r.str("type"))
		}
		if r := owner.copy("Origin", "https://evil.example").do(method, v1+path, tc.body); r.str("type") != "urn:zedhub:problem:origin-rejected" {
			t.Errorf("%s from another origin = %d %s", tc.route, r.status, r.str("type"))
		}
	}
}

// TestAB15_RBACHiddenAndMissingLookEqual compares whole answers.
func TestAB15_RBACHiddenAndMissingLookEqual(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	hidden := f.addUser("member-b", f.grant(store.RoleMember, netB)).String()
	admin, _, _ := f.enroll("admin-a")
	nodeB := f.node(owner, netB, "node-b", 1)
	keyB := owner.want(201, "POST", v1+"/networks/"+netB+"/preauth-keys", `{"expiresInSeconds":60}`).str("credentialId")
	tagB := owner.want(201, "POST", v1+"/networks/"+netB+"/tags", `{"name":"web"}`).str("tagId")
	bindingB := owner.want(200, "GET", v1+"/role-bindings?networkId="+netB, "").body["items"].([]any)[0].(map[string]any)["bindingId"].(string)
	id, _ := store.NewID()
	missing := id.String()

	for _, tc := range []struct{ method, hidden, missing, body string }{
		{"GET", "/networks/" + netB, "/networks/" + missing, ""},
		{"PATCH", "/networks/" + netB, "/networks/" + missing, `{"name":"x"}`},
		{"GET", "/networks/" + netB + "/nodes", "/networks/" + missing + "/nodes", ""},
		{"GET", "/networks/" + netA + "/nodes/" + nodeB, "/networks/" + netA + "/nodes/" + missing, ""},
		{"POST", "/networks/" + netA + "/nodes/" + nodeB + "/disable", "/networks/" + netA + "/nodes/" + missing + "/disable", ""},
		{"POST", "/networks/" + netA + "/nodes/" + nodeB + "/expire", "/networks/" + netA + "/nodes/" + missing + "/expire", ""},
		{"GET", "/networks/" + netB + "/tags", "/networks/" + missing + "/tags", ""},
		{"GET", "/networks/" + netA + "/tags/" + tagB, "/networks/" + netA + "/tags/" + missing, ""},
		{"DELETE", "/networks/" + netA + "/tags/" + tagB, "/networks/" + netA + "/tags/not-an-id", ""},
		{"DELETE", "/networks/" + netA + "/preauth-keys/" + keyB, "/networks/" + netA + "/preauth-keys/" + missing, ""},
		{"GET", "/users/" + hidden, "/users/" + missing, ""},
		{"GET", "/users?networkId=" + netB, "/users?networkId=" + missing, ""},
		{"GET", "/role-bindings?networkId=" + netB, "/role-bindings?networkId=" + missing, ""},
		{"DELETE", "/role-bindings/" + bindingB, "/role-bindings/" + missing, ""},
		{"GET", "/networks/" + strings.ToUpper(netA), "/networks/not-an-id", ""},
	} {
		a, b := admin.want(404, tc.method, v1+tc.hidden, tc.body), admin.want(404, tc.method, v1+tc.missing, tc.body)
		if fmt.Sprint(a.body, a.header) != fmt.Sprint(b.body, b.header) {
			t.Errorf("%s %s: a hidden object looks different from a missing one:\n%v\n%v", tc.method, tc.hidden, a, b)
		}
	}
	// The same through a request body, also for an account that exists.
	bind := func(user, net string) string {
		return fmt.Sprintf(`{"userId":%q,"role":"member","networkId":%q}`, user, net)
	}
	for _, body := range []string{bind(hidden, netA), bind(missing, netA), bind(hidden, netB), bind(hidden, missing)} {
		admin.want(404, "POST", v1+"/role-bindings", body)
	}
	// An owner sees both networks, but a wrong parent still names nothing.
	owner.want(404, "GET", v1+"/networks/"+netA+"/nodes/"+nodeB, "")
	owner.want(200, "GET", v1+"/networks/"+netB+"/nodes/"+nodeB, "")
}

func TestAB15_RBACFilteredPages(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	var nets []string
	for i := range 6 {
		nets = append(nets, f.network(owner, fmt.Sprintf("net-%d", i), fmt.Sprintf("100.%d.0.0/16", 64+i)))
		f.now = f.now.Add(time.Second)
	}
	f.addUser("auditor", f.grant(store.RoleNetworkAuditor, nets[1]), f.grant(store.RoleNetworkAuditor, nets[4]))
	f.addUser("other", f.grant(store.RoleNetworkAuditor, nets[1]))
	auditor := f.login("auditor")

	walk := func(b *browser, path, id string) (ids []string, cursors []string) {
		next := ""
		for range 20 {
			q := "?limit=1"
			if next != "" {
				q += "&cursor=" + url.QueryEscape(next)
			}
			r := b.want(200, "GET", v1+path+q, "")
			for _, item := range r.body["items"].([]any) {
				ids = append(ids, item.(map[string]any)[id].(string))
			}
			if next = r.str("nextCursor"); next == "" {
				return ids, cursors
			}
			cursors = append(cursors, next)
		}
		t.Fatal("the listing does not end")
		return nil, nil
	}
	if ids, _ := walk(owner, "/networks", "networkId"); !slices.Equal(ids, nets) {
		t.Fatalf("owner sees %v, want %v", ids, nets)
	}
	ids, cursors := walk(auditor, "/networks", "networkId")
	if !slices.Equal(ids, []string{nets[1], nets[4]}) || len(cursors) != 1 {
		t.Fatalf("auditor sees %v with %d cursors", ids, len(cursors))
	}
	if users, _ := walk(auditor, "/users", "userId"); len(users) != 2 {
		t.Fatalf("auditor sees %d users, want 2", len(users))
	}

	// A cursor belongs to one caller, one path and one filter.
	c := url.QueryEscape(cursors[0])
	raw, _, _ := strings.Cut(cursors[0], ".")
	auditor.want(200, "GET", v1+"/networks?cursor="+c, "")
	f.login("other").want(400, "GET", v1+"/networks?cursor="+c, "")
	auditor.want(400, "GET", v1+"/users?cursor="+c, "")
	for _, q := range []string{"cursor=" + raw, "cursor=" + raw + ".", "cursor=" + c + "A", "cursor=x&cursor=y", "limit=0", "limit=-1", "limit=x", "limit=",
		"limit=1&limit=2", "offset=1", "networkId=" + nets[1], "limit=%zz", "limit=99999999999"} {
		auditor.want(400, "GET", v1+"/networks?"+q, "")
	}
	auditor.want(400, "GET", v1+"/networks/"+nets[1]+"?limit=1", "")
	auditor.want(200, "GET", v1+"/networks?limit=100000", "")
	f.start() // A restart ends open listings.
	auditor.want(400, "GET", v1+"/networks?cursor="+c, "")
}

func TestRBACStrongTags(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	path := v1 + "/networks/" + netA
	tag := owner.want(200, "GET", path, "").header.Get("ETag")

	// Enrolling a node must not refuse a waiting edit of the settings.
	f.now = f.now.Add(time.Minute)
	f.node(owner, netA, "node-1", 1)
	if got := owner.want(200, "GET", path, "").header.Get("ETag"); got != tag {
		t.Fatal("a node change moved the tag of the network settings")
	}
	for _, bad := range []string{"*", "W/" + tag, strings.Trim(tag, `"`), tag + "," + tag, `""`, ""} {
		owner.copy("If-Match", bad).want(400, "PATCH", path, `{"name":"x"}`)
	}
	owner.copy("If-Match", tag, "If-Match", tag).want(400, "PATCH", path, `{"name":"x"}`)
	b := owner.copy("If-Match", tag)
	for _, body := range []string{`{}`, `{"name":null}`, `{"name":"a","name":"b"}`, `{"requireApproval":null}`, `{"name":"x","networkId":"y"}`,
		`{"nodeKeyLifetimeS":0}`, `{"nodeKeyLifetimeS":9223372036854775807}`, `{"ipv4Prefix":"100.64.0.1/16"}`, `{"name":"` + netA + `"}`, `[]`, `{} {}`} {
		b.want(400, "PATCH", path, body)
	}
	b.want(409, "PATCH", path, `{"ipv4Prefix":"100.70.0.0/16"}`) // The prefix is in use.
	events := f.auditCount()
	b.want(200, "PATCH", path, `{"name":"net-a"}`)
	if f.auditCount() != events {
		t.Fatal("an edit without a change wrote an audit event")
	}
	// Two edits in one second: the second one must see the first.
	r := b.want(200, "PATCH", path, `{"name":"renamed"}`)
	if r.str("name") != "renamed" || r.header.Get("ETag") == tag || r.body["nodeKeyLifetimeS"] != float64(15_552_000) {
		t.Fatalf("update = %v", r.body)
	}
	b.want(412, "PATCH", path, `{"name":"again"}`)
	b.want(412, "PATCH", path, `{"name":"renamed"}`) // Also when nothing would change.
	b.want(412, "DELETE", path, "")
	owner.copy("If-Match", r.header.Get("ETag")).want(409, "DELETE", path, "") // It has nodes.

	netB := v1 + "/networks/" + f.network(owner, "net-b", "100.65.0.0/16")
	owner.copy("If-Match", owner.want(200, "GET", netB, "").header.Get("ETag")).want(204, "DELETE", netB, "")
	owner.want(404, "GET", netB, "")
}

func TestRBACReplay(t *testing.T) {
	f := newFixture(t)
	bossID := f.addUser("boss", ownerGrant).String()
	owner, _, _ := f.enroll("boss")
	once := owner.copy("Idempotency-Key", "key-1")
	body := `{"name":"net-a","ipv4Prefix":"100.64.0.0/16"}`
	netA := once.want(201, "POST", v1+"/networks", body).str("networkId")
	events := f.auditCount()
	if again := once.want(201, "POST", v1+"/networks", body); again.str("networkId") != netA || again.header.Get("ETag") == "" {
		t.Fatalf("replay = %v", again.body)
	}
	once.want(422, "POST", v1+"/networks", body+" ")
	owner.want(409, "POST", v1+"/networks", body)
	if f.auditCount() != events {
		t.Fatal("a replay wrote an audit event")
	}

	// The key counts per route and per account, and only where it is offered.
	keys := v1 + "/networks/" + netA + "/preauth-keys"
	first := once.want(201, "POST", keys, `{"expiresInSeconds":60}`)
	second := once.want(201, "POST", keys, `{"expiresInSeconds":60}`)
	problem, _ := second.body["problem"].(map[string]any)
	if first.str("secret") == "" || second.str("credentialId") != first.str("credentialId") || second.str("secret") != "" ||
		problem["type"] != "urn:zedhub:problem:secret-already-delivered" {
		t.Fatalf("second delivery = %v", second.body)
	}
	for _, bad := range []string{"", strings.Repeat("k", 129), "tab\there", "ümlaut"} {
		owner.copy("Idempotency-Key", bad).want(400, "POST", keys, `{"expiresInSeconds":60}`)
	}
	owner.copy("Idempotency-Key", "a", "Idempotency-Key", "a").want(400, "POST", keys, `{"expiresInSeconds":60}`)
	once.want(400, "POST", v1+"/users", `{"username":"alice","password":"`+newPass+`"}`)
	once.want(400, "POST", v1+"/auth/login", loginBody("boss", goodPass))
	once.want(400, "POST", v1+"/auth/logout", "")
	once.want(400, "GET", v1+"/networks", "")
	once.want(400, "DELETE", v1+"/networks/"+netA, "")

	// An action: the second request does not find an illegal transition.
	node := v1 + "/networks/" + netA + "/nodes/" + f.node(owner, netA, "node-1", 1)
	for range 2 {
		if r := once.want(200, "POST", node+"/disable", ""); r.str("state") != "disabled" {
			t.Fatalf("state = %s", r.str("state"))
		}
	}
	owner.want(409, "POST", node+"/disable", "")

	// The admin loses the network. The stored answer must not survive that.
	adminID := f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA)).String()
	admin, secret, _ := f.enroll("admin-a")
	mine := admin.copy("Idempotency-Key", "key-1")
	if r := mine.want(201, "POST", keys, `{"expiresInSeconds":60}`); r.str("secret") == "" || r.str("credentialId") == first.str("credentialId") {
		t.Fatal("two accounts share one idempotency key")
	}
	for _, item := range owner.want(200, "GET", v1+"/role-bindings?networkId="+netA, "").body["items"].([]any) {
		if b := item.(map[string]any); b["userId"] == adminID {
			owner.copy("If-Match", b["etag"].(string)).want(204, "DELETE", v1+"/role-bindings/"+b["bindingId"].(string), "")
		}
	}
	mine.want(401, "POST", keys, `{"expiresInSeconds":60}`) // The session ended with the role.
	f.now = f.now.Add(time.Minute)
	back := f.browser()
	back.want(200, "POST", v1+"/auth/login", loginBody("admin-a", goodPass))
	back.want(200, "POST", v1+"/auth/totp", `{"code":"`+f.codeFor(secret)+`"}`)
	back.copy("Idempotency-Key", "key-1").want(404, "POST", keys, `{"expiresInSeconds":60}`)

	// The last owner stays, also for its own request.
	for _, item := range owner.want(200, "GET", v1+"/role-bindings", "").body["items"].([]any) {
		if b := item.(map[string]any); b["userId"] == bossID {
			if r := owner.copy("If-Match", b["etag"].(string)).want(409, "DELETE", v1+"/role-bindings/"+b["bindingId"].(string), ""); r.str("type") != "urn:zedhub:problem:last-owner" {
				t.Fatalf("type = %s", r.str("type"))
			}
		}
	}
}

func TestRBACConcurrentReplay(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	keys := v1 + "/networks/" + f.network(owner, "net-a", "100.64.0.0/16") + "/preauth-keys"
	events := f.auditCount()
	var mu sync.Mutex
	secrets, ids := 0, map[string]bool{}
	var wg sync.WaitGroup
	for range 8 {
		b := owner.copy("Idempotency-Key", "same")
		wg.Go(func() {
			r := b.plain("POST", keys, `{"expiresInSeconds":60}`)
			mu.Lock()
			defer mu.Unlock()
			ids[r.str("credentialId")] = true
			if r.status != 201 {
				t.Errorf("status = %d", r.status)
			}
			if r.str("secret") != "" {
				secrets++
			}
		})
	}
	wg.Wait()
	if secrets != 1 || len(ids) != 1 || f.auditCount() != events+1 {
		t.Fatalf("%d secrets, %d keys, %d events for one request", secrets, len(ids), f.auditCount()-events)
	}
}

func TestAB15_RBACGrantCeilingAndDirectory(t *testing.T) {
	f := newFixture(t)
	bossID := f.addUser("boss", ownerGrant).String()
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	created := owner.want(201, "POST", v1+"/users", fmt.Sprintf(`{"username":"admin-a","password":%q,"grants":[{"role":"network-admin","networkId":%q}]}`, goodPass, netA))
	if created.header.Get("ETag") == "" || created.body["totpEnrolled"] != false {
		t.Fatalf("created = %v", created.body)
	}
	alice := owner.want(201, "POST", v1+"/users", fmt.Sprintf(`{"username":"alice","password":%q,"grants":[{"role":"member","networkId":%q}]}`, goodPass, netA)).str("userId")
	admin, _, _ := f.enroll("admin-a")
	bind := func(role, net string) string {
		if net != "" {
			net = `,"networkId":"` + net + `"`
		}
		return fmt.Sprintf(`{"userId":%q,"role":%q%s}`, alice, role, net)
	}
	admin.want(403, "POST", v1+"/role-bindings", bind("network-admin", netA))
	admin.want(403, "POST", v1+"/role-bindings", bind("owner", ""))
	for _, bad := range []string{bind("owner", netA), bind("member", ""), bind("root", netA), bind("", netA)} {
		owner.want(400, "POST", v1+"/role-bindings", bad)
	}
	admin.want(201, "POST", v1+"/role-bindings", bind("network-auditor", netA))
	hashed := f.hasher.hashed
	admin.want(403, "POST", v1+"/users", loginBody("bob", goodPass))
	if f.hasher.hashed != hashed {
		t.Fatal("a refused caller caused password work")
	}

	// Staff see the name of an account, not how well it is protected.
	r := admin.want(200, "GET", v1+"/users/"+alice, "")
	if len(r.body) != 4 || r.header.Get("ETag") != "" {
		t.Fatalf("an admin sees %v", r.body)
	}
	full := owner.want(200, "GET", v1+"/users/"+alice, "")
	path, tag := v1+"/users/"+alice, full.header.Get("ETag")
	edit := owner.copy("If-Match", tag)
	for _, body := range []string{`{}`, `{"displayName":"a","state":"disabled"}`, `{"state":"deleted"}`, `{"roles":[]}`, `{"username":"x"}`, `{"displayName":"a\u0007"}`} {
		edit.want(400, "PATCH", path, body)
	}
	edit.want(422, "PATCH", path, `{"password":"short"}`)

	victim := f.login("alice")
	r = edit.want(200, "PATCH", path, `{"password":"`+newPass+`"}`)
	victim.want(401, "GET", v1+"/me", "")
	edit.want(412, "PATCH", path, `{"displayName":"Alice"}`)
	r = owner.copy("If-Match", r.header.Get("ETag")).want(200, "PATCH", path, `{"displayName":"Alice"}`)
	r = owner.copy("If-Match", r.header.Get("ETag")).want(200, "PATCH", path, `{"state":"disabled"}`)
	f.browser().want(401, "POST", v1+"/auth/login", loginBody("alice", newPass))
	owner.copy("If-Match", r.header.Get("ETag")).want(204, "DELETE", path, "")
	owner.want(404, "GET", path, "")
	owner.want(409, "POST", v1+"/users", loginBody("alice", goodPass)) // A name is never used again.

	// A stolen owner session cannot set the password of its own account, and
	// the last owner cannot lock everybody out.
	self := v1 + "/users/" + bossID
	me := owner.copy("If-Match", owner.want(200, "GET", self, "").header.Get("ETag"))
	me.want(403, "PATCH", self, `{"password":"`+newPass+`"}`)
	me.want(409, "PATCH", self, `{"state":"disabled"}`)
	me.want(409, "DELETE", self, "")
	owner.want(200, "GET", v1+"/me", "")
}

func TestRBACRelays(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA))
	auditor := f.login("auditor")
	r := owner.want(201, "POST", v1+"/relays", relayBody("relay-1"))
	path := v1 + "/relays/" + r.str("relayId")
	seen := func(b *browser) []any { return b.want(200, "GET", v1+"/relays", "").body["items"].([]any) }
	if v := seen(auditor)[0].(map[string]any); v["etag"] != nil || v["updatedAt"] != nil || v["ipv4Addr"] != "192.0.2.7" {
		t.Fatalf("an auditor sees %v", v)
	}
	if v := seen(owner)[0].(map[string]any); v["etag"] != r.header.Get("ETag") {
		t.Fatalf("an owner sees %v", v)
	}
	b := owner.copy("If-Match", r.header.Get("ETag"))
	for _, body := range []string{`{}`, `{"enabled":false,"name":"x"}`, `{"enabled":null}`, `{"tcpPort":0}`, `{"tcpPort":65536}`, `{"name":null}`,
		`{"ipv4Addr":"2001:db8::1"}`, `{"ipv6Addr":"192.0.2.1"}`, `{"identityPubKey":"AAAA"}`, `{"udpRelayPort":1}`} {
		b.want(400, "PATCH", path, body)
	}
	r = b.want(200, "PATCH", path, `{"ipv4Addr":null,"tcpPort":8443}`)
	if r.body["ipv4Addr"] != nil || r.body["tcpPort"] != float64(8443) || r.str("name") != "relay-1" {
		t.Fatalf("update = %v", r.body)
	}
	b.want(412, "PATCH", path, `{"enabled":false}`)
	r = owner.copy("If-Match", r.header.Get("ETag")).want(200, "PATCH", path, `{"enabled":false}`)
	if len(seen(auditor)) != 0 || len(seen(owner)) != 1 {
		t.Fatal("only an owner sees a disabled relay")
	}
	b = owner.copy("If-Match", r.header.Get("ETag"))
	b.want(204, "DELETE", path, "")
	b.want(404, "DELETE", path, "")
	b.want(404, "PATCH", path, `{"enabled":true}`)
}

func TestAB21_RBACNoSecrets(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	secret := owner.want(201, "POST", v1+"/networks/"+netA+"/preauth-keys", `{"expiresInSeconds":60}`).str("secret")
	f.seen.Reset()
	const marker = "marker-in-a-request"
	owner.want(200, "GET", v1+"/networks/"+netA+"/preauth-keys", "")
	owner.want(400, "POST", v1+"/networks", `{"name":"`+marker+`"`)
	owner.want(400, "POST", v1+"/networks", `{"`+marker+`":1}`)
	owner.want(404, "GET", v1+"/networks/"+marker, "")
	owner.want(400, "GET", v1+"/networks?"+marker+"=1", "")
	owner.want(201, "POST", v1+"/users", loginBody("alice", newPass))
	owner.want(200, "GET", v1+"/users", "")
	page, err := f.db.ListAuditEvents(context.Background(), nil, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := json.Marshal(page.Items)
	all := f.seen.String() + string(audit) + strings.Join(f.events.events, "\n")
	for name, bad := range map[string]string{"key": secret, "marker": marker, "password": newPass, "hash": fmt.Sprintf("%x", newPass), "verifier": "verifier", "salt": "salt"} {
		if strings.Contains(strings.ToLower(all), strings.ToLower(bad)) {
			t.Errorf("%s appears in a response, an event or the audit log", name)
		}
	}
	for _, e := range page.Items {
		if strings.HasPrefix(e.Action, "preauth_key.") && !strings.HasPrefix(e.Actor, "user:") {
			t.Errorf("%s has the actor %q", e.Action, e.Actor)
		}
	}
}

func TestAB04_RBACLoadLimitOnRoutes(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	b, _, _ := f.enroll("boss")
	f.limited = true
	f.start()
	status := 0
	for range 40 {
		// Refused attempts count too.
		if status = b.do("POST", v1+"/networks", `{"name":""}`).status; status == 429 {
			break
		}
	}
	r := b.do("POST", v1+"/me/password", `{}`)
	if status != 429 || r.status != 429 || r.header.Get("Retry-After") == "" {
		t.Fatalf("status = %d, %d, Retry-After %q", status, r.status, r.header.Get("Retry-After"))
	}
	b.want(200, "GET", v1+"/me", "")
	b.want(204, "POST", v1+"/auth/logout", "")
}

func TestRBACDeadline(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	b, _, _ := f.enroll("boss")
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancel()
	b.ctx = ctx
	if r := b.want(503, "GET", v1+"/networks", ""); r.header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
}
