package bootstrap

import (
	"net"
	"slices"
	"testing"
)

type roamEvents struct{ got []string }

func (e *roamEvents) Disco(event, reason string, _ bool) { e.got = append(e.got, event+" "+reason) }

func TestRoaming_AddressesBeforeConnections(t *testing.T) {
	var got []string
	step := func(name string) func() { return func() { got = append(got, name) } }
	closes := func(name string) func(affectedFunc) {
		return func(affected affectedFunc) {
			if affected(nil, nil) {
				got = append(got, name)
			}
		}
	}
	events := &roamEvents{}
	r := newRoaming(func() string { return "zedhub0" }, events, []func(){step("discovery"), step("ports")}, []func(affectedFunc){closes("relay"), closes("control")})
	r.react(func(_, _ net.Addr) bool { return true })
	if want := []string{"discovery", "ports", "relay", "control"}; !slices.Equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	r.event("monitor_degraded", true)
	if want := []string{"network changed", "network monitor_degraded"}; !slices.Equal(events.got, want) {
		t.Fatalf("events = %v, want %v", events.got, want)
	}
}
