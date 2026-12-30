package httpapi_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/store"
)

type auditTarget struct {
	action, kind, id, network string
}

type sendMutation func(b *browser, body string, ids ...string) reply

type mutationRoute struct {
	route  string
	status int
	userID string
	run    func(sendMutation) []auditTarget
}

// Use the registered pattern for the request as well as the coverage check.
func routeRequest(t *testing.T, route string, ids ...string) (method, path string) {
	t.Helper()
	method, path, _ = strings.Cut(route, " ")
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "{") {
			if len(ids) == 0 || ids[0] == "" {
				t.Fatalf("%s: missing %s", route, part)
			}
			parts[i], ids = ids[0], ids[1:]
		}
	}
	if len(ids) != 0 {
		t.Fatalf("%s: unused path IDs", route)
	}
	return method, v1 + strings.Join(parts, "/")
}

func checkRouteCoverage(t *testing.T, registered, covered []string) {
	t.Helper()
	for _, route := range registered {
		if !slices.Contains(covered, route) {
			t.Errorf("no case for registered route %s", route)
		}
	}
	for _, route := range covered {
		if !slices.Contains(registered, route) {
			t.Errorf("case for unregistered route %s", route)
		}
	}
}

// P3-10 section 16.4, P4-01 and API/01 (subnet routes and exits). Keep the
// action strings independent of the constants used by the handlers (PG-57).
func mutationRoutes(f *fixture) []mutationRoute {
	t := f.t
	boss := f.addUser("boss", ownerGrant).String()
	owner, ownerSecret, _ := f.enroll("boss")
	net := f.network(owner, "net-a", "100.64.0.0/16")
	base := v1 + "/networks/" + net
	aliceID := f.addUser("alice", f.grant(store.RoleMember, net)).String()
	alice := f.browser()
	adminID := f.addUser("admin", f.grant(store.RoleNetworkAdmin, net)).String()
	admin := f.browser()
	admin.want(200, "POST", v1+"/auth/login", loginBody("admin", goodPass))
	join, code, fingerprint := f.makeJoinRequest(net, 1, "laptop")
	reject, _, _ := f.makeJoinRequest(net, 2, "desktop")
	node := join.String()

	match := func(r reply) *browser { return owner.copy("If-Match", r.header.Get("ETag")) }
	edit := func(path string) *browser { return match(owner.want(200, "GET", path, "")) }
	nextCode := func(secret string) string {
		f.now = f.now.Add(time.Minute)
		return f.codeFor(secret)
	}
	global := func(action, kind, id string) []auditTarget {
		return []auditTarget{{action, kind, id, ""}}
	}
	scoped := func(action, kind, id string) []auditTarget {
		return []auditTarget{{action, kind, id, net}}
	}
	var adminSecret, aliceSecret, other, key, route, exit, token, user, initialBinding string
	var tag, binding, relay reply
	return []mutationRoute{
		{"POST /auth/login", 200, aliceID, func(send sendMutation) []auditTarget {
			send(alice, loginBody("alice", goodPass))
			return global("session.create", "user", aliceID)
		}},
		{"POST /auth/enroll", 200, adminID, func(send sendMutation) []auditTarget {
			adminSecret = send(admin, `{}`).str("secret")
			return global("totp.enroll_start", "user", adminID)
		}},
		{"POST /auth/enroll/confirm", 200, adminID, func(send sendMutation) []auditTarget {
			send(admin, `{"code":"`+f.codeFor(adminSecret)+`"}`)
			return []auditTarget{{"totp.enroll", "user", adminID, ""}, {"session.create", "user", adminID, ""}}
		}},
		{"POST /auth/totp", 200, boss, func(send sendMutation) []auditTarget {
			b := f.browser()
			b.want(200, "POST", v1+"/auth/login", loginBody("boss", goodPass))
			send(b, `{"code":"`+nextCode(ownerSecret)+`"}`)
			return global("session.create", "user", boss)
		}},
		{"POST /auth/logout", 204, adminID, func(send sendMutation) []auditTarget {
			cookie, err := auth.ParseToken(admin.cookies["__Host-zedhub_session"])
			if err != nil {
				t.Fatal("missing admin session")
			}
			session, _, err := f.db.AuthenticateSession(t.Context(), cookie.Hash(), f.now.Unix())
			if err != nil {
				t.Fatal(err)
			}
			send(admin, "")
			return global("session.logout", "session", session.SessionID.String())
		}},
		{"POST /networks", 201, boss, func(send sendMutation) []auditTarget {
			other = send(owner, `{"name":"net-b","ipv4Prefix":"100.65.0.0/16"}`).str("networkId")
			return []auditTarget{{"network.create", "network", other, other}}
		}},
		{"PATCH /networks/{net}", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(base), `{"requireApproval":true}`, net)
			return scoped("network.update", "network", net)
		}},
		{"DELETE /networks/{net}", 204, boss, func(send sendMutation) []auditTarget {
			send(edit(v1+"/networks/"+other), "", other)
			return []auditTarget{{"network.delete", "network", other, other}}
		}},
		{"PUT /dns/settings", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(v1+"/dns/settings"), `{"baseDomain":"mesh.internal"}`)
			return global("dns.settings.update", "dns_settings", "")
		}},
		{"PUT /networks/{net}/dns", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(base+"/dns"), `{"enabled":true,"splitRoutes":[]}`, net)
			return scoped("network.dns.update", "network", net)
		}},
		{"POST /enrollments/lookup", 200, aliceID, func(send sendMutation) []auditTarget {
			send(alice, fmt.Sprintf(`{"userCode":%q}`, code))
			return nil // Lookup only reads the request (ADR-206).
		}},
		{"POST /enrollments/confirm", 200, aliceID, func(send sendMutation) []auditTarget {
			send(alice, fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fingerprint))
			return scoped("join_request.confirm", "join_request", node)
		}},
		{"POST /networks/{net}/nodes/{node}/approve", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, node)
			return scoped("node.approve", "join_request", node)
		}},
		{"POST /networks/{net}/nodes/{node}/reject", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, reject.String())
			return scoped("node.reject", "join_request", reject.String())
		}},
		{"POST /networks/{net}/preauth-keys", 201, boss, func(send sendMutation) []auditTarget {
			key = send(owner, `{"expiresInSeconds":600}`, net).str("credentialId")
			return scoped("preauth_key.create", "preauth_credential", key)
		}},
		{"DELETE /networks/{net}/preauth-keys/{key}", 204, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, key)
			return scoped("preauth_key.revoke", "preauth_credential", key)
		}},
		{"POST /networks/{net}/policy/validate", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, emptyPolicy, net)
			return nil // Validation never publishes a policy (ADR-201).
		}},
		{"PUT /networks/{net}/policy", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(base+"/policy"), emptyPolicy, net)
			revisions := items(owner.want(200, "GET", base+"/policy/revisions", ""))
			if len(revisions) != 1 {
				t.Fatalf("got %d policy revisions, want 1", len(revisions))
			}
			return scoped("policy.publish", "policy", revisions[0]["documentId"].(string))
		}},
		{"PUT /networks/{net}/policy", 200, boss, func(send sendMutation) []auditTarget {
			// The first publication with an existing echo grant is an import (ADR-201).
			legacy := f.network(owner, "legacy", "100.66.0.0/16")
			networkID, _ := store.ParseID(legacy)
			from, _ := store.ParseID(f.node(owner, legacy, "source", 3))
			to, _ := store.ParseID(f.node(owner, legacy, "dest", 4))
			grant := mustID(t)
			if _, err := f.db.CreateEchoGrant(t.Context(), store.CreateEchoGrantParams{
				GrantID: grant, NetworkID: networkID, SourceNodeID: from, DestNodeID: to, CreatedAt: f.now.Unix(), CreatedBy: "test",
				Audit: store.AuditInput{Actor: "test", Action: "grant.create", TargetType: "echo_grant", TargetID: &grant, Outcome: "success", OccurredAt: f.now.Unix()},
			}); err != nil {
				t.Fatal(err)
			}
			path := v1 + "/networks/" + legacy + "/policy"
			preview := owner.want(200, "GET", path, "")
			send(match(preview), canonicalJSON(t, preview.body["policy"]), legacy)
			revisions := items(owner.want(200, "GET", path+"/revisions", ""))
			if len(revisions) != 1 {
				t.Fatalf("got %d imported policy revisions, want 1", len(revisions))
			}
			return []auditTarget{{"policy.importEcho", "policy", revisions[0]["documentId"].(string), legacy}}
		}},
		{"POST /networks/{net}/routes/{route}/approve", 200, boss, func(send sendMutation) []auditTarget {
			const prefix = "192.0.2.0/24"
			f.advertiseRoutes(net, node, prefix)
			route = f.routeID(owner, net, node, prefix)
			send(owner, "", net, route)
			return scoped("route.approve", "subnet_route", route)
		}},
		{"POST /networks/{net}/routes/{route}/revoke", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, route)
			return scoped("route.revoke", "subnet_route", route)
		}},
		{"POST /networks/{net}/exits/{exit}/approve", 200, boss, func(send sendMutation) []auditTarget {
			exit = f.offerExit(owner, net, node)
			send(owner, "", net, exit)
			return scoped("exit.approve", "exit_route", exit)
		}},
		{"POST /networks/{net}/exits/{exit}/revoke", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, exit)
			return scoped("exit.revoke", "exit_route", exit)
		}},
		{"POST /networks/{net}/tags", 201, boss, func(send sendMutation) []auditTarget {
			tag = send(owner, `{"name":"web"}`, net)
			return scoped("tag.create", "tag", tag.str("tagId"))
		}},
		{"PATCH /networks/{net}/tags/{tag}", 200, boss, func(send sendMutation) []auditTarget {
			id := tag.str("tagId")
			tag = send(match(tag), `{"name":"frontend"}`, net, id)
			return scoped("tag.rename", "tag", id)
		}},
		{"PATCH /networks/{net}/nodes/{node}", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, fmt.Sprintf(`{"tagIds":[%q]}`, tag.str("tagId")), net, node)
			return scoped("node.tags.set", "node", node)
		}},
		{"PATCH /networks/{net}/nodes/{node}", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, `{"tagIds":[]}`, net, node)
			return scoped("node.tags.set", "node", node)
		}},
		{"DELETE /networks/{net}/tags/{tag}", 204, boss, func(send sendMutation) []auditTarget {
			send(match(tag), "", net, tag.str("tagId"))
			return scoped("tag.delete", "tag", tag.str("tagId"))
		}},
		{"PATCH /networks/{net}/nodes/{node}", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, `{"name":"renamed"}`, net, node)
			return scoped("node.rename", "node", node)
		}},
		{"POST /networks/{net}/nodes/{node}/disable", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, node)
			return scoped("node.disable", "node", node)
		}},
		{"POST /networks/{net}/nodes/{node}/enable", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, node)
			return scoped("node.enable", "node", node)
		}},
		{"POST /networks/{net}/nodes/{node}/expire", 200, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, node)
			return scoped("node.expire", "node", node)
		}},
		{"DELETE /networks/{net}/nodes/{node}", 204, boss, func(send sendMutation) []auditTarget {
			send(owner, "", net, node)
			return scoped("node.remove", "node", node)
		}},
		{"POST /users", 201, boss, func(send sendMutation) []auditTarget {
			user = send(owner, fmt.Sprintf(`{"username":"bob","password":%q,"grants":[{"role":"member","networkId":%q}]}`, goodPass, net)).str("userId")
			for _, item := range items(owner.want(200, "GET", v1+"/role-bindings?networkId="+net, "")) {
				if item["userId"] == user {
					initialBinding = item["bindingId"].(string)
				}
			}
			return []auditTarget{{"user.create", "user", user, ""}, {"role.grant", "role_binding", initialBinding, net}}
		}},
		{"PATCH /users/{user}", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(v1+"/users/"+user), `{"displayName":"Bob"}`, user)
			return global("user.update", "user", user)
		}},
		{"PATCH /users/{user}", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(v1+"/users/"+user), fmt.Sprintf(`{"password":%q}`, newPass), user)
			return global("user.password_reset", "user", user)
		}},
		{"PATCH /users/{user}", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(v1+"/users/"+user), `{"state":"disabled"}`, user)
			return global("user.disable", "user", user)
		}},
		{"PATCH /users/{user}", 200, boss, func(send sendMutation) []auditTarget {
			send(edit(v1+"/users/"+user), `{"state":"active"}`, user)
			return global("user.enable", "user", user)
		}},
		{"POST /role-bindings", 201, boss, func(send sendMutation) []auditTarget {
			binding = send(owner, fmt.Sprintf(`{"userId":%q,"role":"network-auditor","networkId":%q}`, user, net))
			return scoped("role.grant", "role_binding", binding.str("bindingId"))
		}},
		{"DELETE /role-bindings/{binding}", 204, boss, func(send sendMutation) []auditTarget {
			send(match(binding), "", binding.str("bindingId"))
			return scoped("role.revoke", "role_binding", binding.str("bindingId"))
		}},
		{"DELETE /users/{user}", 204, boss, func(send sendMutation) []auditTarget {
			send(edit(v1+"/users/"+user), "", user)
			return []auditTarget{{"user.delete", "user", user, ""}, {"role.revoke", "role_binding", initialBinding, net}}
		}},
		{"POST /relays", 201, boss, func(send sendMutation) []auditTarget {
			relay = send(owner, relayBody("relay-1"))
			return global("relay.add", "relay", relay.str("relayId"))
		}},
		{"PATCH /relays/{relay}", 200, boss, func(send sendMutation) []auditTarget {
			id := relay.str("relayId")
			relay = send(match(relay), `{"tcpPort":8443}`, id)
			return global("relay.update", "relay", id)
		}},
		{"PATCH /relays/{relay}", 200, boss, func(send sendMutation) []auditTarget {
			id := relay.str("relayId")
			relay = send(match(relay), `{"enabled":false}`, id)
			return global("relay.disable", "relay", id)
		}},
		{"PATCH /relays/{relay}", 200, boss, func(send sendMutation) []auditTarget {
			id := relay.str("relayId")
			relay = send(match(relay), `{"enabled":true}`, id)
			return global("relay.enable", "relay", id)
		}},
		{"DELETE /relays/{relay}", 204, boss, func(send sendMutation) []auditTarget {
			send(match(relay), "", relay.str("relayId"))
			return global("relay.remove", "relay", relay.str("relayId"))
		}},
		{"POST /api-tokens", 201, aliceID, func(send sendMutation) []auditTarget {
			token = send(alice, tokenBody("", net, "network:read")).str("tokenId")
			return global("token.create", "api_token", token)
		}},
		{"DELETE /api-tokens/{token}", 204, aliceID, func(send sendMutation) []auditTarget {
			send(alice, "", token)
			return global("token.revoke", "api_token", token)
		}},
		{"POST /me/totp", 200, aliceID, func(send sendMutation) []auditTarget {
			aliceSecret = send(alice, fmt.Sprintf(`{"password":%q}`, goodPass)).str("secret")
			return global("totp.enroll_start", "user", aliceID)
		}},
		{"POST /me/totp/confirm", 200, aliceID, func(send sendMutation) []auditTarget {
			send(alice, `{"code":"`+f.codeFor(aliceSecret)+`"}`)
			return []auditTarget{{"totp.enroll", "user", aliceID, ""}, {"session.create", "user", aliceID, ""}}
		}},
		{"POST /me/recovery-codes", 200, aliceID, func(send sendMutation) []auditTarget {
			send(alice, fmt.Sprintf(`{"password":%q,"code":%q}`, goodPass, nextCode(aliceSecret)))
			return global("totp.recovery_codes_rotate", "user", aliceID)
		}},
		{"POST /me/password", 204, aliceID, func(send sendMutation) []auditTarget {
			send(alice, fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q,"code":%q}`, goodPass, newPass, nextCode(aliceSecret)))
			return global("user.password_change", "user", aliceID)
		}},
	}
}

func auditSnapshot(f *fixture) map[store.ID]store.AuditEvent {
	f.t.Helper()
	out := make(map[store.ID]store.AuditEvent)
	page := store.PageRequest{Limit: store.MaxPageLimit}
	for {
		events, err := f.db.ListAuditEvents(f.t.Context(), nil, page)
		if err != nil {
			f.t.Fatal(err)
		}
		for _, e := range events.Items {
			out[e.EventID] = e
		}
		if events.NextCursor == "" {
			return out
		}
		page.Cursor = events.NextCursor
	}
}

func TestAuditAPI_MutationRouteMatrix(t *testing.T) {
	f := newFixture(t)
	var registered, covered []string
	for _, route := range f.api.(*httpapi.API).Routes() {
		method, _, _ := strings.Cut(route, " ")
		if method != "GET" && method != "HEAD" {
			registered = append(registered, route)
		}
	}
	for _, tc := range mutationRoutes(f) {
		var added map[store.ID]store.AuditEvent
		want := tc.run(func(b *browser, body string, ids ...string) reply {
			covered = append(covered, tc.route)
			method, path := routeRequest(t, tc.route, ids...)
			before := auditSnapshot(f)
			r := b.want(tc.status, method, path, body)
			// Events in one second sort by random ID, not by insertion order (ADR-210).
			added = auditSnapshot(f)
			for id := range before {
				if _, ok := added[id]; !ok {
					t.Errorf("%s removed an earlier audit event", tc.route)
				}
				delete(added, id)
			}
			return r
		})
		expected := make(map[auditTarget]int)
		for _, target := range want {
			if target.kind != "dns_settings" && target.id == "" {
				t.Fatalf("%s: missing target ID for %s", tc.route, target.action)
			}
			expected[target]++
		}
		got := make(map[auditTarget]int)
		for _, e := range added {
			if e.Actor != "user:"+tc.userID || e.Outcome != "success" {
				t.Errorf("%s: %s actor = %q, outcome = %q, want user:%s and success", tc.route, e.Action, e.Actor, e.Outcome, tc.userID)
			}
			target := auditTarget{action: e.Action, kind: e.TargetType}
			if e.NetworkID != nil {
				target.network = e.NetworkID.String()
			}
			if e.TargetID != nil {
				if len(e.TargetID) != len(store.ID{}) {
					t.Fatalf("%s: %s target has %d bytes", tc.route, e.Action, len(e.TargetID))
				}
				target.id = store.ID(e.TargetID).String()
			}
			got[target]++
		}
		if !maps.Equal(got, expected) {
			t.Errorf("%s: added %+v, want %+v", tc.route, got, expected)
		}
	}
	checkRouteCoverage(t, registered, covered)
}
