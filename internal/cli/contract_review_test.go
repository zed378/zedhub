package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// AB-01/P1-12: a rejected lifecycle state must retain its documented exit code
// in text output too, otherwise shell automation treats a disabled node as up.
func TestAB01_CLIInactiveUpTextExit(t *testing.T) {
	for _, state := range []string{"disabled", "expired", "removed"} {
		t.Run(state, func(t *testing.T) {
			var out, stderr bytes.Buffer
			r := Runner{Stdout: &out, Stderr: &stderr, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return json.RawMessage(`{"state":"` + state + `"}`), nil
			})}
			if got := r.Run(context.Background(), []string{"up"}); got != 5 {
				t.Fatalf("inactive up exit=%d, want 5", got)
			}
			if strings.Contains(out.String(), "Overlay is up") {
				t.Fatal("inactive node reported activation")
			}
		})
	}
}

// ADR-110/P1-12: the CLI must cancel its wait after the initial 60 s budget.
// synctest advances virtual time; this test never sleeps for a real minute.
func TestCLIUpDefaultDeadlineVirtualTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out, stderr bytes.Buffer
		start := time.Now()
		r := Runner{Stdout: &out, Stderr: &stderr, Caller: callFunc(func(ctx context.Context, _, _ string, _ any) (json.RawMessage, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})}
		if got := r.Run(context.Background(), []string{"up"}); got != 7 {
			t.Fatalf("canceled wait exit=%d, want timeout exit 7", got)
		}
		if elapsed := time.Since(start); elapsed != 60*time.Second {
			t.Fatalf("up wait=%v, want 60s", elapsed)
		}
		if out.Len() != 0 || !strings.Contains(stderr.String(), "timed out") {
			t.Fatal("deadline produced success output or no timeout diagnostic")
		}
	})
}
