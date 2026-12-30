//go:build !linux && !windows && !darwin

package wg

import (
	"context"
	"testing"
)

// ADR-033 / P1-09: compiled stubs cannot report a usable dataplane or a
// successful host mutation when Linux facilities are unavailable.
func TestUnsupportedPlatformRefusesDataplaneOperations(t *testing.T) {
	const message = "wireguard dataplane is unsupported on this operating system"
	m, err := NewManager(ManagerConfig{InterfaceName: "zhlab-wg", Backend: BackendUserspace})
	if m != nil || err != ErrUnsupportedPlatform || err.Error() != message {
		t.Fatalf("unsupported constructor returned manager=%v error=%v", m, err)
	}
	var stub Manager
	ctx := context.Background()
	for name, op := range map[string]func() error{
		"ensure":   func() error { return stub.EnsureDevice(ctx, true) },
		"apply":    func() error { return stub.Apply(ctx, DeviceSpec{}) },
		"verify":   func() error { return stub.Verify(ctx, DeviceSpec{}) },
		"isolate":  func() error { return stub.Isolate(ctx) },
		"teardown": func() error { return stub.Teardown(ctx) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := op(); err != ErrUnsupportedPlatform || err.Error() != message {
				t.Fatalf("unsupported operation returned %v", err)
			}
		})
	}
	if peers, err := stub.PeerHandshakes(ctx); peers != nil || err != ErrUnsupportedPlatform || err.Error() != message {
		t.Fatalf("unsupported readback returned peers=%v error=%v", peers, err)
	}
}
