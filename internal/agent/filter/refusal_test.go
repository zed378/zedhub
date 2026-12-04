package filter

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// ADR-106/AB-10: refusal permits one gate-only write, without ownership adoption.
func TestAB10_RefusedVersionCloseOnly(t *testing.T) {
	for _, mode := range []string{"", "fail"} {
		t.Run("close_"+mode, func(t *testing.T) {
			m, dir := testNFTManager(t, "open")
			if err := os.WriteFile(filepath.Join(dir, "version"), []byte("nftables v1.2.0\n"), 0600); err != nil {
				t.Fatal(err)
			}
			helperMode(t, dir, mode)
			ctx := context.Background()
			if err := m.EnsureClosedTable(ctx, true); !errors.Is(err, ErrUnsupportedNFTVersion) {
				t.Fatal(err)
			}
			closer, ok := any(m).(interface{ CloseGateOnVersionRefusal(context.Context) error })
			if !ok {
				t.Fatal("missing ADR-106 close-only operation")
			}
			err := closer.CloseGateOnVersionRefusal(ctx)
			if (err != nil) != (mode == "fail") {
				t.Fatalf("close error: %v", err)
			}
			if mode == "fail" && (!errors.Is(err, ErrTransactionFailed) || strings.Contains(err.Error(), "synthetic-u90-secret-canary")) {
				t.Fatalf("unsafe failure: %v", err)
			}
			_ = closer.CloseGateOnVersionRefusal(ctx)
			if m.owned || m.versionChecked {
				t.Fatal("refusal close authorized normal operations")
			}
			if err := m.EnsureClosedTable(ctx, true); !errors.Is(err, ErrUnsupportedNFTVersion) {
				t.Fatal(err)
			}
			if err := m.OpenGate(ctx, time.Second); err == nil {
				t.Fatal("opened refused filter")
			}
			if err := m.ReplaceSets(ctx, admission.FilterPolicy{}); err == nil {
				t.Fatal("replaced refused filter")
			}
			if err := m.FlushLiveSets(ctx); err == nil {
				t.Fatal("flushed live sets")
			}
			if err := m.CloseGate(ctx); err == nil {
				t.Fatal("ordinary close adopted ownership")
			}
			if err := m.DeleteTable(ctx); err == nil {
				t.Fatal("deleted refused table")
			}
			if _, err := m.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); err == nil {
				t.Fatal("verified refused filter")
			}
			want := "--version\n-f -\nflush set inet zhlab-smoke gate_open\n"
			if calls := strings.ReplaceAll(helperCalls(t, dir), "\r\n", "\n"); calls != want {
				t.Fatalf("unexpected commands: %q", calls)
			}
			state, err := os.ReadFile(filepath.Join(dir, "state"))
			if err != nil {
				t.Fatal(err)
			}
			if mode == "fail" {
				if !bytes.Equal(state, readFixture(t, "open")) {
					t.Fatal("failed command changed state")
				}
			} else {
				snap, err := ParseAndVerifyTableJSON(state, m.table, m.ifname)
				if err != nil || len(snap.GateOpen) != 0 {
					t.Fatalf("gate not closed: %v", err)
				}
			}
		})
	}
}

// ADR-106 does not authorize this bypass when probing fails or support is known.
func TestAB10_RefusalCloseRequiresRefusedVersion(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(map[bool]string{false: "supported", true: "canceled"}[canceled], func(t *testing.T) {
			m, dir := testNFTManager(t, "open")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if canceled {
				cancel()
			}
			if err := m.CloseGateOnVersionRefusal(ctx); err == nil {
				t.Fatal("close accepted without version refusal")
			}
			if calls := helperCalls(t, dir); strings.Contains(calls, "-f") {
				t.Fatalf("unexpected write: %q", calls)
			}
		})
	}
}
