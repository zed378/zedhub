//go:build linux

package abuse

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
)

type refusalCloseStore struct {
	state.Store
	owned bool
	err   error
}

func (s refusalCloseStore) CurrentBootID() ([16]byte, error) { return [16]byte{1}, nil }
func (s refusalCloseStore) Load(state.ExpectedBinding, bool) (*state.Record, bool, error) {
	if s.err != nil || !s.owned {
		return nil, false, s.err
	}
	return &state.Record{}, true, nil
}

// ADR-106: any dataplane access here is an unauthorized extra mutation.
type refusalCloseDataplane struct{}

// The installer detaches and tears down after a refused start; none of these
// calls may touch a host object in this test.
func (refusalCloseDataplane) EnsureDevice(context.Context, bool) error    { return nil }
func (refusalCloseDataplane) Apply(context.Context, wg.DeviceSpec) error  { return nil }
func (refusalCloseDataplane) Verify(context.Context, wg.DeviceSpec) error { return nil }
func (refusalCloseDataplane) Isolate(context.Context) error               { return nil }
func (refusalCloseDataplane) Teardown(context.Context) error              { return nil }

// ADR-106/AB-10/AB-11: drive the real nft process boundary through Installer.Start.
// The helper uses only ordinary files, so root and ordinary users exercise the
// same path without changing any namespace, table or host networking object.
func TestAB10_AB11_NFTVersionRefusalClosesOnlyOwnedGate(t *testing.T) {
	for _, mode := range []string{"owned", "unowned", "corrupt", "flush-fails"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("U199_NFT_DIR", dir)
			t.Setenv("U199_NFT_FAIL", mode)
			binary := filepath.Join(dir, "nft")
			script := `#!/bin/sh
printf '%s\n' "$*" >> "$U199_NFT_DIR/calls"
if [ "$*" = '--version' ]; then
  printf 'nftables v1.0.9\n'
  exit 0
fi
[ "$*" = '-f -' ] || exit 31
IFS= read -r line || exit 32
printf '%s\n' "$line" >> "$U199_NFT_DIR/calls"
[ "$line" = 'flush set inet zhlab-u199 gate_open' ] || exit 33
if IFS= read -r extra; then exit 34; fi
[ "$U199_NFT_FAIL" != 'flush-fails' ] || exit 35
printf 'closed' > "$U199_NFT_DIR/gate"
`
			if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			store := refusalCloseStore{owned: mode == "owned" || mode == "flush-fails"}
			if mode == "corrupt" {
				store.err = state.ErrCorruptRecord
			}
			// Each fresh manager represents a new process; cleanup and repeated
			// Start on the same instance must not cause another close (ADR-106).
			for range 3 {
				for name, value := range map[string]string{"calls": "", "gate": "open", "unrelated": "untouched"} {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				manager, err := filter.NewManager(filter.Config{TableName: "zhlab-u199", InterfaceName: "zhlab-wg", NFTBinary: binary})
				if err != nil {
					t.Fatal(err)
				}
				installer, err := install.NewInstaller(install.Config{
					Local:            admission.LocalIdentity{NetworkID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222", NodePublicKey: [32]byte{1}},
					ControllerOrigin: "https://controller.example", Enrolled: store.owned,
					Filter: manager, Dataplane: refusalCloseDataplane{}, StateStore: store,
				})
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				for range 2 {
					// A corrupt ownership record fails closed before any version
					// decision, so only ErrFilterUnavailable is required there.
					if err := installer.Start(ctx, [32]byte{2}); !errors.Is(err, install.ErrFilterUnavailable) || (mode != "corrupt" && !errors.Is(err, filter.ErrUnsupportedNFTVersion)) {
						t.Fatalf("startup must remain refused: %v", err)
					}
				}
				if err := installer.Down(ctx); err == nil {
					t.Fatal("cleanup hid version refusal")
				}
				_ = installer.CloseGateOnExpiry(ctx)
				wantCalls := "--version\n"
				if store.owned {
					wantCalls += "-f -\nflush set inet zhlab-u199 gate_open\n"
				}
				calls, err := os.ReadFile(filepath.Join(dir, "calls"))
				if mode == "corrupt" {
					// No ownership means no close authority (AB-11): never a flush.
					if err != nil || strings.Contains(string(calls), "-f -") {
						t.Fatalf("corrupt record must not flush: %q, %v", calls, err)
					}
				} else if err != nil || string(calls) != wantCalls {
					t.Fatalf("unexpected nft calls %q, error %v; want %q", calls, err, wantCalls)
				}
				wantGate := "open"
				if mode == "owned" {
					wantGate = "closed"
				}
				for name, want := range map[string]string{"gate": wantGate, "unrelated": "untouched"} {
					got, err := os.ReadFile(filepath.Join(dir, name))
					if err != nil || string(got) != want {
						t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
					}
				}
				status := installer.Status()
				if status.Started || status.GateOpen || status.HasActiveSessionSnapshot {
					t.Fatalf("refusal reported ready: %+v", status)
				}
				if mode == "flush-fails" && !errors.Is(installer.Down(ctx), filter.ErrTransactionFailed) {
					t.Fatal("close failure not retained")
				}
			}
		})
	}
}
