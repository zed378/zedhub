package transport

import (
	"strconv"
	"testing"
	"time"
)

func TestNodeSeen(t *testing.T) {
	r := NewStreamRegistry(0, nil)
	check := func(step string, connected, ended bool) {
		t.Helper()
		if c, at := r.NodeSeen("a"); c != connected || at.IsZero() == ended {
			t.Fatalf("%s: connected %v, ended %v", step, c, at)
		}
	}
	noop := func() {}
	check("unknown", false, false)
	first := r.bindNode("a", 1, noop)
	check("connected", true, false)
	second := r.bindNode("a", 2, noop)
	first()
	check("the end of a replaced stream", true, false)
	second()
	check("closed", false, true)

	for name, end := range map[string]func(){
		"node revoked":   func() { r.RevokeNodeStream("a") },
		"stream revoked": func() { r.RevokeStream("a", 3) },
		"shutdown":       r.RevokeAll,
	} {
		delete(r.seen, "a")
		r.bindNode("a", 3, noop)
		end()
		check(name, false, true)
	}
}

// The oldest entry goes first, so an old node cannot push out recent ones.
func TestAB05_SeenNodesAreBounded(t *testing.T) {
	r := NewStreamRegistry(0, nil)
	for i := range maxSeenNodes {
		r.seen[strconv.Itoa(i)] = time.Unix(int64(i), 0)
	}
	r.bindNode("new", 1, func() {})()
	if len(r.seen) != maxSeenNodes {
		t.Fatalf("%d entries", len(r.seen))
	}
	if _, at := r.NodeSeen("0"); !at.IsZero() {
		t.Fatal("the oldest entry is still there")
	}
	if _, at := r.NodeSeen("new"); at.IsZero() {
		t.Fatal("the new entry is missing")
	}
}
