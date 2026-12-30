//go:build darwin

package wg

import (
	"net"
	"testing"
)

// These only read. Runs that change the system are M-01 to M-10.
func TestMacReadsHostNetwork(t *testing.T) {
	host := newHostNetwork()
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	if found, err := host.exists("lo0"); err != nil || !found {
		t.Fatalf("exists = %t, %v", found, err)
	}
	if found, err := host.exists("zedhub-none"); err != nil || found {
		t.Fatalf("exists = %t, %v", found, err)
	}
	id := uint64(lo.Index) // #nosec G115 -- a positive index
	if addrs, err := host.addrs(id); err != nil || len(addrs) == 0 {
		t.Fatalf("addrs = %d, %v", len(addrs), err)
	}
	if _, err := host.routes(id); err != nil {
		t.Fatal(err)
	}
	if host.ready(id, TunnelMTU) == nil {
		t.Fatal("the loopback interface passed as a tunnel")
	}
}
