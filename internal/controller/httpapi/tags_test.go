package httpapi_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestTagRoutes(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA, netB := f.network(owner, "net-a", "100.64.0.0/16"), f.network(owner, "net-b", "100.65.0.0/16")
	aliceID := f.addUser("alice", f.grant(store.RoleMember, netA))
	alice := f.login("alice")
	at := v1 + "/networks/" + netA
	foreign := owner.want(201, "POST", v1+"/networks/"+netB+"/tags", `{"name":"web"}`).str("tagId")

	// Create, also twice with one key.
	once := owner.copy("Idempotency-Key", "tag-1")
	made := once.want(201, "POST", at+"/tags", `{"name":"web"}`)
	web := made.str("tagId")
	if again := once.want(201, "POST", at+"/tags", `{"name":"web"}`); again.str("tagId") != web {
		t.Fatalf("the repeated request made %s", again.str("tagId"))
	}
	for _, body := range []string{`{}`, `{"name":"Web"}`, `{"name":"a b"}`, `{"name":"x","color":"red"}`, `{"name":"` + strings.Repeat("a", 33) + `"}`} {
		owner.want(400, "POST", at+"/tags", body)
	}

	// Rename needs the current tag of the object.
	etag := made.header.Get("ETag")
	renamed := owner.copy("If-Match", etag).want(200, "PATCH", at+"/tags/"+web, `{"name":"front"}`)
	owner.copy("If-Match", etag).want(412, "PATCH", at+"/tags/"+web, `{"name":"back"}`)
	if items := owner.want(200, "GET", at+"/tags", "").body["items"].([]any); len(items) != 1 || items[0].(map[string]any)["name"] != "front" {
		t.Fatalf("tags = %v", items)
	}

	// Tags of a node.
	node := f.node(owner, netA, "node-1", 1)
	netID, _ := store.ParseID(netA)
	nodeID, _ := store.ParseID(node)
	if _, err := f.db.SetNodeOwner(context.Background(), store.SetNodeOwnerParams{NetworkID: netID, NodeID: nodeID, UserID: aliceID, NowUnix: f.now.Unix(),
		Audit: store.AuditInput{Actor: "test", Action: "node.owner.set", TargetType: "node", Outcome: "success", OccurredAt: f.now.Unix()}}); err != nil {
		t.Fatal(err)
	}
	path := at + "/nodes/" + node
	if r := alice.want(200, "GET", path, ""); r.str("ownerUserId") != aliceID.String() || len(r.body["tagIds"].([]any)) != 0 {
		t.Fatalf("own node = %v", r.body)
	}
	alice.want(200, "PATCH", path, `{"name":"mine"}`)
	alice.want(403, "PATCH", path, `{"tagIds":[]}`)
	alice.want(403, "POST", path+"/expire", "")
	for _, body := range []string{`{}`, `{"name":null}`, `{"tagIds":null}`, `{"tagIds":["x"]}`, `{"tagIds":"` + web + `"}`, `{"name":"x","tagIds":[]}`,
		`{"tagIds":["` + strings.Repeat(web+`","`, store.MaxTagsPerNode) + web + `"]}`} {
		owner.want(400, "PATCH", path, body)
	}
	if r := owner.want(422, "PATCH", path, `{"tagIds":["`+foreign+`"]}`); r.str("type") != "urn:zedhub:problem:unknown-tag" {
		t.Fatalf("a foreign tag = %s", r.str("type"))
	}
	if r := owner.want(200, "PATCH", path, `{"tagIds":["`+web+`"]}`); r.body["ownerUserId"] != nil || fmt.Sprint(r.body["tagIds"]) != "["+web+"]" {
		t.Fatalf("tagged node = %v", r.body)
	}
	alice.want(404, "GET", path, "")

	// Filters of the node list belong to the cursor.
	f.node(owner, netA, "node-2", 2)
	count := func(query string) int {
		t.Helper()
		return len(owner.want(200, "GET", at+"/nodes?"+query, "").body["items"].([]any))
	}
	for query, want := range map[string]int{
		"tag=" + web: 1, "tag=" + foreign: 0, "user=" + aliceID.String(): 0, "state=active": 2, "state=expired": 0, "state=active&tag=" + web: 1,
	} {
		if got := count(query); got != want {
			t.Errorf("%s lists %d nodes, want %d", query, got, want)
		}
	}
	for _, query := range []string{"state=unknown", "state=", "tag=x", "user=x", "tag=" + web + "&tag=" + web, "owner=x"} {
		owner.want(400, "GET", at+"/nodes?"+query, "")
	}
	next := owner.want(200, "GET", at+"/nodes?state=active&limit=1", "").str("nextCursor")
	owner.want(200, "GET", at+"/nodes?state=active&cursor="+next, "")
	owner.want(400, "GET", at+"/nodes?cursor="+next, "")
	owner.want(400, "GET", at+"/nodes?state=disabled&cursor="+next, "")

	// A tag in use stays.
	del := owner.copy("If-Match", renamed.header.Get("ETag"))
	if r := del.want(409, "DELETE", at+"/tags/"+web, ""); r.str("type") != "urn:zedhub:problem:tag-in-use" {
		t.Fatalf("delete a used tag = %s", r.str("type"))
	}
	owner.want(200, "PATCH", path, `{"tagIds":[]}`)
	owner.want(422, "POST", at+"/preauth-keys", `{"expiresInSeconds":60,"tagIds":["`+foreign+`"]}`)
	owner.want(400, "POST", at+"/preauth-keys", `{"expiresInSeconds":60,"tagIds":["x"]}`)
	key := owner.want(201, "POST", at+"/preauth-keys", `{"expiresInSeconds":60,"tagIds":["`+web+`"]}`)
	if fmt.Sprint(key.body["tagIds"]) != "["+web+"]" || key.str("secret") == "" {
		t.Fatalf("tagged key = %v", key.body["tagIds"])
	}
	del.want(409, "DELETE", at+"/tags/"+web, "")
	owner.want(204, "DELETE", at+"/preauth-keys/"+key.str("credentialId"), "")
	del.want(204, "DELETE", at+"/tags/"+web, "")
	owner.want(404, "GET", at+"/tags/"+web, "")

	// A forced expiry, once for one Idempotency-Key.
	force := owner.copy("Idempotency-Key", "expire-1")
	for range 2 {
		if r := force.want(200, "POST", path+"/expire", ""); r.str("state") != "expired" {
			t.Fatalf("state = %s", r.str("state"))
		}
	}
	owner.want(409, "POST", path+"/enable", "")
}

// A network that no device ever joined can be deleted after any change to it.
// Roles have to be revoked first, and other networks keep their rows (ADR-217).
func TestDeleteUsedNetwork(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	prepare := func(name, prefix string) string {
		at := v1 + "/networks/" + f.network(owner, name, prefix)
		tag := owner.want(201, "POST", at+"/tags", `{"name":"web"}`)
		owner.copy("If-Match", tag.header.Get("ETag")).want(200, "PATCH", at+"/tags/"+tag.str("tagId"), `{"name":"front"}`)
		owner.want(201, "POST", at+"/preauth-keys", `{"expiresInSeconds":600,"tagIds":["`+tag.str("tagId")+`"]}`)
		dns := owner.want(200, "GET", at+"/dns", "").header.Get("ETag")
		owner.copy("If-Match", dns).want(200, "PUT", at+"/dns", `{"enabled":true,"splitRoutes":[]}`)
		policy := owner.want(200, "GET", at+"/policy", "").header.Get("ETag")
		owner.copy("If-Match", policy).want(200, "PUT", at+"/policy", `{"version":1,"groups":[],"allow":[],"tests":[]}`)
		return at
	}
	at, other := prepare("net-a", "100.64.0.0/16"), prepare("net-b", "100.65.0.0/16")
	id := strings.TrimPrefix(at, v1+"/networks/")
	f.addUser("alice", f.grant(store.RoleMember, id))
	remove := func(status int, at string) {
		t.Helper()
		etag := owner.want(200, "GET", at, "").header.Get("ETag")
		owner.copy("If-Match", etag).want(status, "DELETE", at, "")
	}
	remove(409, at)
	if items := owner.want(200, "GET", at+"/preauth-keys", "").body["items"].([]any); len(items) != 1 {
		t.Fatalf("a refused deletion left %d keys", len(items))
	}
	binding := owner.want(200, "GET", v1+"/role-bindings?networkId="+id, "").body["items"].([]any)[0].(map[string]any)
	owner.copy("If-Match", binding["etag"].(string)).want(204, "DELETE", v1+"/role-bindings/"+binding["bindingId"].(string), "")
	remove(204, at)
	owner.want(404, "GET", at, "")
	if items := owner.want(200, "GET", other+"/preauth-keys", "").body["items"].([]any); len(items) != 1 {
		t.Fatalf("the other network has %d keys", len(items))
	}

	f.node(owner, strings.TrimPrefix(other, v1+"/networks/"), "node-1", 1)
	remove(409, other)
}
