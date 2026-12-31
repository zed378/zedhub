//go:build windows

package wg

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// TestRealAdapter drives a real Wintun adapter. It changes the network of the
// computer, so it runs only on a test machine that asks for it, elevated and
// with wintun.dll next to the test program.
func TestRealAdapter(t *testing.T) {
	if os.Getenv("ZEDHUB_REAL_ADAPTER") != "1" {
		t.Skip("set ZEDHUB_REAL_ADAPTER=1 on a Windows test machine")
	}
	m, err := NewManager(ManagerConfig{InterfaceName: "zhlab-real0", Backend: BackendUserspace, Wrap: func(d tun.Device) tun.Device { return d }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if os.Getenv("ZEDHUB_REAL_ADAPTER_CHILD") == "1" {
		if err := errors.Join(m.EnsureDevice(ctx, false), m.Apply(ctx, inProcessSpec(t))); err != nil {
			t.Fatal(err)
		}
		os.Exit(3) // Like a crash: nothing is taken down.
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRealAdapter$") // #nosec G204 -- this test program
	child.Env = append(os.Environ(), "ZEDHUB_REAL_ADAPTER_CHILD=1")
	if out, err := child.CombinedOutput(); child.ProcessState.ExitCode() != 3 {
		t.Fatalf("crashing child: %v\n%s", err, out)
	}
	for round := range 2 { // Each round finds what a crash or the round before left.
		if err := m.EnsureDevice(ctx, false); err != nil {
			t.Fatalf("round %d, create: %v", round, err)
		}
		spec := inProcessSpec(t)
		start := time.Now()
		if err := m.Apply(ctx, spec); err != nil {
			t.Errorf("round %d, apply: %v", round, err)
		}
		t.Logf("apply took %v", time.Since(start))
		if err := m.Verify(ctx, spec); err != nil {
			addrs, addrErr := m.host.addrs(m.id)
			routes, routeErr := m.host.routes(m.id)
			t.Errorf("round %d, verify: %v; addresses %v %v, routes %v %v", round, err, addrs, addrErr, routes, routeErr)
		}
		time.Sleep(8 * time.Second) // Windows adds a missing link-local address after 6.5 s.
		if err := m.Verify(ctx, spec); err != nil {
			addrs, _ := m.host.addrs(m.id)
			t.Errorf("round %d, verify again: %v; addresses %v", round, err, addrs)
		}
		if err := m.Isolate(ctx); err != nil {
			t.Errorf("round %d, isolate: %v", round, err)
		}
		if err := m.Teardown(ctx); err != nil {
			t.Errorf("round %d, teardown: %v", round, err)
		}
		if found, err := m.host.exists("zhlab-real0"); found || err != nil {
			t.Errorf("round %d: adapter still there: %v, %v", round, found, err)
		}
	}
}
