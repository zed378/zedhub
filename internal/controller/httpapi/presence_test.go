package httpapi_test

import (
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

type fakePresence struct {
	connected bool
	ended     time.Time
	fetched   time.Time
}

func (p *fakePresence) Node(store.ID) (bool, time.Time) { return p.connected, p.ended }
func (p *fakePresence) RelayFetched(store.ID) time.Time { return p.fetched }

func TestConnectionState(t *testing.T) {
	f := newFixture(t)
	p := &fakePresence{}
	f.presence = p
	f.start()
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	node := v1 + "/networks/" + netA + "/nodes/" + f.node(owner, netA, "node-1", 1)
	owner.want(201, "POST", v1+"/relays", relayBody("relay-1"))
	first := func(path string) map[string]any {
		t.Helper()
		return owner.want(200, "GET", path, "").body["items"].([]any)[0].(map[string]any)
	}
	check := func(step string, connected bool, seen, fetched any) {
		t.Helper()
		for name, v := range map[string]map[string]any{"node": owner.want(200, "GET", node, "").body, "list": first(v1 + "/networks/" + netA + "/nodes")} {
			at, present := v["lastSeenAt"]
			if v["connected"] != connected || !present || at != seen {
				t.Errorf("%s: %s = %v, %v", step, name, v["connected"], at)
			}
		}
		if at, present := first(v1 + "/relays")["lastFetchedAt"]; !present || at != fetched {
			t.Errorf("%s: relay = %v", step, at)
		}
	}
	check("after a restart", false, nil, nil)
	earlier, now := f.now.Add(-time.Hour), f.now.UTC().Format(time.RFC3339)
	p.connected, p.ended, p.fetched = true, earlier, f.now
	check("connected again", true, now, now)
	p.connected = false
	check("gone", false, earlier.UTC().Format(time.RFC3339), now)
}
