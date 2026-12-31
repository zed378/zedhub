package httpapi_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/store"
)

type idorEnv struct {
	f         *fixture
	owner     *browser
	ownerTOTP string

	netA, netB         string
	nodeA, nodeB       string
	routeA, routeB     string
	exitA, exitB       string
	tagA, tagB         string
	keyA, keyB         string
	memberA, memberB   string
	bindingA, bindingB string
	relay              string
	ownerTokenB        string
	missing            string
	policyETagA        string
}

func newIDOREnv(t *testing.T) *idorEnv {
	t.Helper()
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, ownerTOTP, _ := f.enroll("boss")

	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")

	memberA := f.addUser("member-a", f.grant(store.RoleMember, netA)).String()
	memberB := f.addUser("member-b", f.grant(store.RoleMember, netB)).String()

	nodeA := f.node(owner, netA, "node-a", 1)
	nodeB := f.node(owner, netB, "node-b", 2)

	setupNetwork := func(netIDStr, nodeIDStr string, prefix string) (routeID, exitID, tagID, keyID, bindingID, policyETag string) {
		netID, err := store.ParseID(netIDStr)
		if err != nil {
			t.Fatal(err)
		}
		nodeID, err := store.ParseID(nodeIDStr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.SetAdvertisedRoutes(context.Background(), netID, nodeID, []netip.Prefix{netip.MustParsePrefix(prefix)}, f.now.Unix()); err != nil {
			t.Fatal(err)
		}
		routeID = owner.want(200, "GET", v1+"/networks/"+netIDStr+"/routes", "").body["items"].([]any)[0].(map[string]any)["routeId"].(string)
		if err := f.db.SetExitOffer(context.Background(), netID, nodeID, true, false, f.now.Unix()); err != nil {
			t.Fatal(err)
		}
		exitID = owner.want(200, "GET", v1+"/networks/"+netIDStr+"/exits", "").body["items"].([]any)[0].(map[string]any)["exitId"].(string)
		tagID = owner.want(201, "POST", v1+"/networks/"+netIDStr+"/tags", `{"name":"web"}`).str("tagId")
		keyID = owner.want(201, "POST", v1+"/networks/"+netIDStr+"/preauth-keys", `{"expiresInSeconds":600}`).str("credentialId")
		bindings := items(owner.want(200, "GET", v1+"/role-bindings?networkId="+netIDStr, ""))
		if len(bindings) != 1 {
			t.Fatalf("expected 1 binding in %s, got %d", netIDStr, len(bindings))
		}
		bindingID = bindings[0]["bindingId"].(string)
		policyETag = owner.want(200, "GET", v1+"/networks/"+netIDStr+"/policy", "").header.Get("ETag")
		return routeID, exitID, tagID, keyID, bindingID, policyETag
	}

	routeA, exitA, tagA, keyA, bindingA, policyETagA := setupNetwork(netA, nodeA, "192.0.2.0/24")
	routeB, exitB, tagB, keyB, bindingB, _ := setupNetwork(netB, nodeB, "198.51.100.0/24")
	relay := owner.want(201, "POST", v1+"/relays", relayBody("relay-1")).str("relayId")
	ownerTokenB := f.token(owner, ownerTOTP, netB, "network:read").str("tokenId")

	return &idorEnv{
		f:           f,
		owner:       owner,
		ownerTOTP:   ownerTOTP,
		netA:        netA,
		netB:        netB,
		nodeA:       nodeA,
		nodeB:       nodeB,
		routeA:      routeA,
		routeB:      routeB,
		exitA:       exitA,
		exitB:       exitB,
		tagA:        tagA,
		tagB:        tagB,
		keyA:        keyA,
		keyB:        keyB,
		memberA:     memberA,
		memberB:     memberB,
		bindingA:    bindingA,
		bindingB:    bindingB,
		relay:       relay,
		ownerTokenB: ownerTokenB,
		missing:     mustID(t).String(),
		policyETagA: policyETagA,
	}
}

// snapshotDB returns a canonical representation of every row in every user table.
// Any mutation, audit event, outbox row, or policy revision changes this string.
func (f *fixture) snapshotDB() string {
	f.t.Helper()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	rows, err := db.QueryContext(f.t.Context(), `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		f.t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			f.t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		f.t.Fatal(err)
	}
	_ = rows.Close()

	var b strings.Builder
	for _, tbl := range tables {
		b.WriteString(tbl)
		b.WriteByte('\n')
		trows, err := db.QueryContext(f.t.Context(), `SELECT * FROM "`+tbl+`"`)
		if err != nil {
			f.t.Fatal(err)
		}
		var skipCols []string
		switch tbl {
		case "api_tokens":
			// API token authentication refreshes last_used_at. Keep all other columns.
			skipCols = []string{"last_used_at"}
		case "sessions":
			// Session authentication slides last_seen_at and idle_expires_at once per minute.
			skipCols = []string{"last_seen_at", "idle_expires_at"}
		}
		appendRows(f.t, &b, trows, skipCols)
	}
	return b.String()
}

func appendRows(t *testing.T, b *strings.Builder, rows *sql.Rows, skipCols []string) {
	t.Helper()
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		var row strings.Builder
		wrote := false
		for i, v := range vals {
			if slices.Contains(skipCols, cols[i]) {
				continue
			}
			if wrote {
				row.WriteByte('|')
			}
			wrote = true
			switch x := v.(type) {
			case nil:
				row.WriteString("NULL")
			case []byte:
				fmt.Fprintf(&row, "x%x", x)
			default:
				fmt.Fprintf(&row, "%T:%v", x, x)
			}
		}
		lines = append(lines, row.String())
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
}

type idorProbe struct {
	name   string
	path   string
	body   string
	ifTag  string
	hidden string
	// absent is the same request with missing IDs in place of tenant B IDs.
	absentPath string
	absentBody string
	// wantStatus overrides the default 404 expectation for routes that return
	// 403/401/422/200-empty rather than 404.
	wantStatus int
	// emptyList asserts that a 200 response returns zero items.
	emptyList bool
	// skipDBCheck is used only for requests expected to return 200.
	skipDBCheck bool
	// totpSecret adds a fresh TOTP code into the body placeholder %CODE%.
	totpSecret string
}

type idorRouteCase struct {
	// nonTenant says why this route does not address tenant B directly
	// (e.g., global-only, session-only, or create-without-ID).
	probes []idorProbe
}

func canonicalProblem(r reply) string {
	raw, _ := json.Marshal(r.body)
	return fmt.Sprintf("status=%d content-type=%s cache-control=%s body=%s",
		r.status, r.header.Get("Content-Type"), r.header.Get("Cache-Control"), string(raw))
}

func (e *idorEnv) routeCases(byToken bool, adminTOTP string) map[string]idorRouteCase {
	n := e.missing
	// Helper for routes where hidden tenant B and missing IDs must both return identical 404s.
	eq404 := func(name, hiddenPath, absentPath, body string) idorProbe {
		return idorProbe{name: name, path: hiddenPath, absentPath: absentPath, body: body, absentBody: body, wantStatus: 404}
	}
	// Helper for mixed A/B body where the response must match missing IDs.
	eqBody := func(name, path, hiddenBody, absentBody string, status int, ifTag string) idorProbe {
		return idorProbe{name: name, path: path, absentPath: path, body: hiddenBody, absentBody: absentBody, wantStatus: status, ifTag: ifTag}
	}
	// Helper for global/owner-only routes denied with 403 regardless of tenant B.
	deny := func(name, path, body string, status int) idorProbe {
		return idorProbe{name: name, path: path, body: body, wantStatus: status}
	}

	netAPath := "/networks/" + e.netA
	netBPath := "/networks/" + e.netB
	netMPath := "/networks/" + n

	sessionOrToken := func(sessionStatus, tokenStatus int) int {
		if byToken {
			return tokenStatus
		}
		return sessionStatus
	}

	return map[string]idorRouteCase{
		"POST /enrollments/lookup": {probes: []idorProbe{
			deny("unknown-code", "/enrollments/lookup", `{"userCode":"2345-6789"}`, sessionOrToken(404, 401)),
		}},
		"POST /enrollments/confirm": {probes: []idorProbe{
			deny("unknown-code", "/enrollments/confirm", `{"userCode":"2345-6789","machineFingerprint":"0000-0000-0000-0000-0000-0000-0000-0000"}`, sessionOrToken(404, 401)),
		}},
		"GET /networks": {probes: []idorProbe{
			{name: "lists-only-a", path: "/networks", wantStatus: 200, skipDBCheck: true},
		}},
		"POST /networks": {probes: []idorProbe{
			deny("cannot-create", "/networks", `{"name":"net-c","ipv4Prefix":"100.66.0.0/16"}`, 403),
		}},
		"GET /networks/{net}": {probes: []idorProbe{
			eq404("tenant-b", netBPath, netMPath, ""),
		}},
		"PATCH /networks/{net}": {probes: []idorProbe{
			eq404("tenant-b", netBPath, netMPath, `{"name":"hijack"}`),
		}},
		"DELETE /networks/{net}": {probes: []idorProbe{
			eq404("tenant-b", netBPath, netMPath, ""),
		}},
		"GET /networks/{net}/dns": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/dns", netMPath+"/dns", ""),
		}},
		"PUT /networks/{net}/dns": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/dns", netMPath+"/dns", `{"enabled":false,"splitRoutes":[]}`),
		}},
		"GET /dns/settings": {probes: []idorProbe{
			deny("global-only", "/dns/settings", "", 403),
		}},
		"PUT /dns/settings": {probes: []idorProbe{
			deny("global-only", "/dns/settings", `{"baseDomain":"example.internal"}`, 403),
		}},
		"GET /networks/{net}/nodes": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/nodes", netMPath+"/nodes", ""),
			{name: "path-a-query-tag-b", path: netAPath + "/nodes?tag=" + e.tagB, wantStatus: 200, emptyList: true, skipDBCheck: true},
			{name: "path-a-query-user-b", path: netAPath + "/nodes?user=" + e.memberB, wantStatus: 200, emptyList: true, skipDBCheck: true},
		}},
		"GET /networks/{net}/nodes/{node}": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB, netMPath+"/nodes/"+n, ""),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB, netAPath+"/nodes/"+n, ""),
		}},
		"PATCH /networks/{net}/nodes/{node}": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB, netMPath+"/nodes/"+n, `{"name":"hijack"}`),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB, netAPath+"/nodes/"+n, `{"name":"hijack"}`),
			eqBody("path-a-node-a-tag-b", netAPath+"/nodes/"+e.nodeA,
				fmt.Sprintf(`{"tagIds":[%q]}`, e.tagB),
				fmt.Sprintf(`{"tagIds":[%q]}`, n), 422, ""),
		}},
		"POST /networks/{net}/nodes/{node}/enable": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB+"/enable", netMPath+"/nodes/"+n+"/enable", ""),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB+"/enable", netAPath+"/nodes/"+n+"/enable", ""),
		}},
		"POST /networks/{net}/nodes/{node}/disable": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB+"/disable", netMPath+"/nodes/"+n+"/disable", ""),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB+"/disable", netAPath+"/nodes/"+n+"/disable", ""),
		}},
		"POST /networks/{net}/nodes/{node}/expire": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB+"/expire", netMPath+"/nodes/"+n+"/expire", ""),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB+"/expire", netAPath+"/nodes/"+n+"/expire", ""),
		}},
		"POST /networks/{net}/nodes/{node}/approve": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB+"/approve", netMPath+"/nodes/"+n+"/approve", ""),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB+"/approve", netAPath+"/nodes/"+n+"/approve", ""),
		}},
		"POST /networks/{net}/nodes/{node}/reject": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB+"/reject", netMPath+"/nodes/"+n+"/reject", ""),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB+"/reject", netAPath+"/nodes/"+n+"/reject", ""),
		}},
		"DELETE /networks/{net}/nodes/{node}": {probes: []idorProbe{
			eq404("net-b-node-b", netBPath+"/nodes/"+e.nodeB, netMPath+"/nodes/"+n, ""),
			eq404("path-a-node-b", netAPath+"/nodes/"+e.nodeB, netAPath+"/nodes/"+n, ""),
		}},
		"GET /networks/{net}/routes": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/routes", netMPath+"/routes", ""),
		}},
		"GET /networks/{net}/routes/{route}": {probes: []idorProbe{
			eq404("net-b-route-b", netBPath+"/routes/"+e.routeB, netMPath+"/routes/"+n, ""),
			eq404("path-a-route-b", netAPath+"/routes/"+e.routeB, netAPath+"/routes/"+n, ""),
		}},
		"POST /networks/{net}/routes/{route}/approve": {probes: []idorProbe{
			eq404("net-b-route-b", netBPath+"/routes/"+e.routeB+"/approve", netMPath+"/routes/"+n+"/approve", ""),
			eq404("path-a-route-b", netAPath+"/routes/"+e.routeB+"/approve", netAPath+"/routes/"+n+"/approve", ""),
		}},
		"POST /networks/{net}/routes/{route}/revoke": {probes: []idorProbe{
			eq404("net-b-route-b", netBPath+"/routes/"+e.routeB+"/revoke", netMPath+"/routes/"+n+"/revoke", ""),
			eq404("path-a-route-b", netAPath+"/routes/"+e.routeB+"/revoke", netAPath+"/routes/"+n+"/revoke", ""),
		}},
		"GET /networks/{net}/exits": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/exits", netMPath+"/exits", ""),
		}},
		"GET /networks/{net}/exits/{exit}": {probes: []idorProbe{
			eq404("net-b-exit-b", netBPath+"/exits/"+e.exitB, netMPath+"/exits/"+n, ""),
			eq404("path-a-exit-b", netAPath+"/exits/"+e.exitB, netAPath+"/exits/"+n, ""),
		}},
		"POST /networks/{net}/exits/{exit}/approve": {probes: []idorProbe{
			eq404("net-b-exit-b", netBPath+"/exits/"+e.exitB+"/approve", netMPath+"/exits/"+n+"/approve", ""),
			eq404("path-a-exit-b", netAPath+"/exits/"+e.exitB+"/approve", netAPath+"/exits/"+n+"/approve", ""),
		}},
		"POST /networks/{net}/exits/{exit}/revoke": {probes: []idorProbe{
			eq404("net-b-exit-b", netBPath+"/exits/"+e.exitB+"/revoke", netMPath+"/exits/"+n+"/revoke", ""),
			eq404("path-a-exit-b", netAPath+"/exits/"+e.exitB+"/revoke", netAPath+"/exits/"+n+"/revoke", ""),
		}},
		"GET /networks/{net}/tags": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/tags", netMPath+"/tags", ""),
		}},
		"POST /networks/{net}/tags": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/tags", netMPath+"/tags", `{"name":"hijack"}`),
		}},
		"GET /networks/{net}/tags/{tag}": {probes: []idorProbe{
			eq404("net-b-tag-b", netBPath+"/tags/"+e.tagB, netMPath+"/tags/"+n, ""),
			eq404("path-a-tag-b", netAPath+"/tags/"+e.tagB, netAPath+"/tags/"+n, ""),
		}},
		"PATCH /networks/{net}/tags/{tag}": {probes: []idorProbe{
			eq404("net-b-tag-b", netBPath+"/tags/"+e.tagB, netMPath+"/tags/"+n, `{"name":"hijack"}`),
			eq404("path-a-tag-b", netAPath+"/tags/"+e.tagB, netAPath+"/tags/"+n, `{"name":"hijack"}`),
		}},
		"DELETE /networks/{net}/tags/{tag}": {probes: []idorProbe{
			eq404("net-b-tag-b", netBPath+"/tags/"+e.tagB, netMPath+"/tags/"+n, ""),
			eq404("path-a-tag-b", netAPath+"/tags/"+e.tagB, netAPath+"/tags/"+n, ""),
		}},
		"GET /networks/{net}/preauth-keys": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/preauth-keys", netMPath+"/preauth-keys", ""),
		}},
		"POST /networks/{net}/preauth-keys": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/preauth-keys", netMPath+"/preauth-keys", `{"expiresInSeconds":60}`),
			eqBody("path-a-body-tag-b", netAPath+"/preauth-keys",
				fmt.Sprintf(`{"expiresInSeconds":60,"tagIds":[%q]}`, e.tagB),
				fmt.Sprintf(`{"expiresInSeconds":60,"tagIds":[%q]}`, n), 422, ""),
		}},
		"DELETE /networks/{net}/preauth-keys/{key}": {probes: []idorProbe{
			eq404("net-b-key-b", netBPath+"/preauth-keys/"+e.keyB, netMPath+"/preauth-keys/"+n, ""),
			eq404("path-a-key-b", netAPath+"/preauth-keys/"+e.keyB, netAPath+"/preauth-keys/"+n, ""),
		}},
		"GET /networks/{net}/policy": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/policy", netMPath+"/policy", ""),
		}},
		"PUT /networks/{net}/policy": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/policy", netMPath+"/policy", emptyPolicy),
			eqBody("path-a-body-node-b", netAPath+"/policy",
				echoPolicy(e.nodeA, e.nodeB),
				echoPolicy(e.nodeA, n), 422, e.policyETagA),
			eqBody("path-a-body-tag-b", netAPath+"/policy",
				fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["tag:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, e.nodeA, e.tagB),
				fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["tag:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, e.nodeA, n), 422, e.policyETagA),
		}},
		"POST /networks/{net}/policy/validate": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/policy/validate", netMPath+"/policy/validate", emptyPolicy),
			eqBody("path-a-body-node-b", netAPath+"/policy/validate",
				echoPolicy(e.nodeA, e.nodeB),
				echoPolicy(e.nodeA, n), 422, ""),
			eqBody("path-a-body-tag-b", netAPath+"/policy/validate",
				fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["tag:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, e.nodeA, e.tagB),
				fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["tag:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, e.nodeA, n), 422, ""),
		}},
		"GET /networks/{net}/policy/revisions": {probes: []idorProbe{
			eq404("tenant-b", netBPath+"/policy/revisions", netMPath+"/policy/revisions", ""),
		}},
		"GET /users": {probes: []idorProbe{
			eq404("query-net-b", "/users?networkId="+e.netB, "/users?networkId="+n, ""),
		}},
		"POST /users": {probes: []idorProbe{
			deny("cannot-create", "/users", fmt.Sprintf(`{"username":"eve","password":%q,"grants":[{"role":"member","networkId":%q}]}`, newPass, e.netB), 403),
		}},
		"GET /users/{user}": {probes: []idorProbe{
			eq404("member-b", "/users/"+e.memberB, "/users/"+n, ""),
		}},
		"PATCH /users/{user}": {probes: []idorProbe{
			deny("owner-only", "/users/"+e.memberB, `{"displayName":"x"}`, 403),
		}},
		"DELETE /users/{user}": {probes: []idorProbe{
			deny("owner-only", "/users/"+e.memberB, "", 403),
		}},
		"GET /role-bindings": {probes: []idorProbe{
			eq404("query-net-b", "/role-bindings?networkId="+e.netB, "/role-bindings?networkId="+n, ""),
		}},
		"POST /role-bindings": {probes: []idorProbe{
			eqBody("net-b-member-a", "/role-bindings",
				fmt.Sprintf(`{"userId":%q,"role":"member","networkId":%q}`, e.memberA, e.netB),
				fmt.Sprintf(`{"userId":%q,"role":"member","networkId":%q}`, e.memberA, n), 404, ""),
			func() idorProbe {
				if byToken {
					return deny("token-cannot-bind-user-b", "/role-bindings", fmt.Sprintf(`{"userId":%q,"role":"member","networkId":%q}`, e.memberB, e.netA), 403)
				}
				return eqBody("net-a-member-b", "/role-bindings",
					fmt.Sprintf(`{"userId":%q,"role":"member","networkId":%q}`, e.memberB, e.netA),
					fmt.Sprintf(`{"userId":%q,"role":"member","networkId":%q}`, n, e.netA), 404, "")
			}(),
		}},
		"DELETE /role-bindings/{binding}": {probes: []idorProbe{
			func() idorProbe {
				if byToken {
					return deny("token-cannot-unbind", "/role-bindings/"+e.bindingB, "", 403)
				}
				return eq404("binding-b", "/role-bindings/"+e.bindingB, "/role-bindings/"+n, "")
			}(),
		}},
		"GET /relays": {probes: []idorProbe{
			deny("global-relay-list", "/relays", "", sessionOrToken(200, 403)),
		}},
		"POST /relays": {probes: []idorProbe{
			deny("owner-only", "/relays", relayBody("relay-2"), 403),
		}},
		"PATCH /relays/{relay}": {probes: []idorProbe{
			deny("owner-only", "/relays/"+e.relay, `{"enabled":false}`, 403),
		}},
		"DELETE /relays/{relay}": {probes: []idorProbe{
			deny("owner-only", "/relays/"+e.relay, "", 403),
		}},
		"GET /audit-events": {probes: []idorProbe{
			eq404("query-net-b", "/audit-events?networkId="+e.netB, "/audit-events?networkId="+n, ""),
			{name: "query-target-node-b", path: "/audit-events?targetId=" + e.nodeB, wantStatus: 200, emptyList: true, skipDBCheck: true},
		}},
		"GET /api-tokens": {probes: []idorProbe{
			deny("caller-scoped", "/api-tokens", "", sessionOrToken(200, 401)),
		}},
		"POST /api-tokens": {probes: []idorProbe{
			func() idorProbe {
				if byToken {
					return deny("token-cannot-mint", "/api-tokens", fmt.Sprintf(`{"name":"x","networkId":%q,"scopes":["network:read"],"password":%q}`, e.netB, goodPass), 401)
				}
				return idorProbe{
					name:       "bind-to-net-b",
					path:       "/api-tokens",
					absentPath: "/api-tokens",
					body:       fmt.Sprintf(`{"name":"x","networkId":%q,"scopes":["network:read"],"password":%q,"code":"%%CODE%%"}`, e.netB, goodPass),
					absentBody: fmt.Sprintf(`{"name":"x","networkId":%q,"scopes":["network:read"],"password":%q,"code":"%%CODE%%"}`, n, goodPass),
					wantStatus: 404,
					totpSecret: adminTOTP,
				}
			}(),
		}},
		"GET /api-tokens/{token}": {probes: []idorProbe{
			func() idorProbe {
				if byToken {
					return deny("session-only", "/api-tokens/"+e.ownerTokenB, "", 401)
				}
				return eq404("owner-token-b", "/api-tokens/"+e.ownerTokenB, "/api-tokens/"+n, "")
			}(),
		}},
		"DELETE /api-tokens/{token}": {probes: []idorProbe{
			func() idorProbe {
				if byToken {
					return deny("session-only", "/api-tokens/"+e.ownerTokenB, "", 401)
				}
				return eq404("owner-token-b", "/api-tokens/"+e.ownerTokenB, "/api-tokens/"+n, "")
			}(),
		}},
		"GET /health": {probes: []idorProbe{
			deny("owner-only", "/health", "", 403),
		}},
	}
}

func runCrossTenantIDOR(t *testing.T, byToken bool) {
	t.Helper()
	e := newIDOREnv(t)
	var (
		caller    *browser
		adminTOTP string
	)
	if byToken {
		limited := slices.DeleteFunc(store.DelegableScopes(), func(s string) bool {
			return slices.Contains([]string{"network:create", "relay:manage", "relay:read", "system:read"}, s)
		})
		caller = e.f.bearer(e.f.token(e.owner, e.ownerTOTP, e.netA, limited...))
	} else {
		e.f.addUser("admin-a", e.f.grant(store.RoleNetworkAdmin, e.netA))
		caller, adminTOTP, _ = e.f.enroll("admin-a")
	}

	// Refresh policyETagA after all users and bindings exist.
	e.policyETagA = e.owner.want(200, "GET", v1+"/networks/"+e.netA+"/policy", "").header.Get("ETag")

	cases := e.routeCases(byToken, adminTOTP)

	// Build the route list from the live route table so any new route without a case fails.
	self := []string{
		"POST /auth/login", "POST /auth/totp", "POST /auth/enroll", "POST /auth/enroll/confirm", "POST /auth/logout",
		"GET /me", "POST /me/password", "POST /me/totp", "POST /me/totp/confirm", "POST /me/recovery-codes",
	}
	want := make([]string, 0, len(cases)+len(self))
	for rt := range cases {
		want = append(want, rt)
	}
	want = append(want, self...)
	got := e.f.api.(*httpapi.API).Routes()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("IDOR cases do not match API.Routes():\n got %q\nwant %q", got, want)
	}

	// Verify GET /networks only exposes tenant A before probing refusals.
	netList := items(caller.want(200, "GET", v1+"/networks", ""))
	if len(netList) != 1 || netList[0]["networkId"] != e.netA {
		t.Fatalf("GET /networks = %v, want only %s", netList, e.netA)
	}

	// Prime last_used_at once so token snapshot comparison stays clean.
	for _, rt := range got {
		if slices.Contains(self, rt) {
			continue
		}
		method, _, _ := strings.Cut(rt, " ")
		rc := cases[rt]
		for _, p := range rc.probes {
			t.Run(rt+"/"+p.name, func(t *testing.T) {
				reqCaller := caller
				if p.ifTag != "" {
					reqCaller = caller.copy("If-Match", p.ifTag)
					if byToken {
						reqCaller.header.Set("Authorization", caller.header.Get("Authorization"))
					}
				}
				body := p.body
				absentBody := p.absentBody
				if p.totpSecret != "" {
					e.f.now = e.f.now.Add(time.Minute)
					body = strings.ReplaceAll(body, "%CODE%", e.f.codeFor(p.totpSecret))
				}
				before := e.f.snapshotDB()
				res := reqCaller.do(method, v1+p.path, body)
				if res.status != p.wantStatus {
					t.Fatalf("%s %s = %d %s, want %d", method, p.path, res.status, res.str("type"), p.wantStatus)
				}
				if p.emptyList {
					if gotItems := items(res); len(gotItems) != 0 {
						t.Fatalf("expected empty list for %s %s, got %v", method, p.path, gotItems)
					}
				}
				if p.absentPath != "" {
					if p.totpSecret != "" {
						e.f.now = e.f.now.Add(time.Minute)
						absentBody = strings.ReplaceAll(absentBody, "%CODE%", e.f.codeFor(p.totpSecret))
					}
					absRes := reqCaller.do(method, v1+p.absentPath, absentBody)
					if absRes.status != p.wantStatus {
						t.Fatalf("%s %s (missing) = %d %s, want %d", method, p.absentPath, absRes.status, absRes.str("type"), p.wantStatus)
					}
					if gotP, wantP := canonicalProblem(res), canonicalProblem(absRes); gotP != wantP {
						t.Fatalf("hidden tenant B response differs from missing ID:\n hidden: %s\nmissing: %s", gotP, wantP)
					}
				}
				if !p.skipDBCheck && p.wantStatus >= 400 {
					after := e.f.snapshotDB()
					if after != before {
						t.Fatalf("refused request %s %s mutated database state:\n%s", method, p.path, diffSnapshots(before, after))
					}
				}
			})
		}
	}
}

func diffSnapshots(before, after string) string {
	bLines := strings.Split(before, "\n")
	aLines := strings.Split(after, "\n")
	var out strings.Builder
	tbl := ""
	limit := min(len(bLines), len(aLines))
	for i := range limit {
		if !strings.Contains(bLines[i], "|") && bLines[i] != "" {
			tbl = bLines[i]
		}
		if bLines[i] != aLines[i] {
			fmt.Fprintf(&out, "[%s] %s => %s; ", tbl, bLines[i], aLines[i])
			if out.Len() > 600 {
				return out.String()
			}
		}
	}
	if len(bLines) != len(aLines) {
		fmt.Fprintf(&out, "line count %d => %d", len(bLines), len(aLines))
	}
	return out.String()
}

// Catches: cross-network IDOR, disclosing existence of tenant B objects via status/body/header
// differences, missing checks on body/query/sub-resource IDs, or state/audit mutation on refusal (AB-15).
func TestAB15_CrossTenantIDOR_User(t *testing.T) {
	runCrossTenantIDOR(t, false)
}

// Catches: an API token bound to network A reading or mutating network B objects, leaking
// existence of network B IDs, or mutating database state on refusal (AB-15, AB-16).
func TestAB15_CrossTenantIDOR_APIToken(t *testing.T) {
	runCrossTenantIDOR(t, true)
}
