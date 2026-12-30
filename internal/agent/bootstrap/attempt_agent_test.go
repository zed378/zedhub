//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-21: replacing the observer with a raw writer must fail this canary test.
func TestAB21_ControlAttemptStructuredCanary(t *testing.T) {
	const canary = "SYNTHETIC_U235_SECRET controller.invalid 192.0.2.235 /secret/key\nforged=true"
	for _, tc := range []struct {
		name, want string
		err        error
	}{
		{"unknown", "other", errors.New(canary)},
		{"auth", "auth_failed", status.Error(codes.PermissionDenied, canary)},
		{"sequence", "sequence_divergence", agentnetmap.ErrSequenceDivergence},
		{"canceled", "canceled", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			observe := attemptLogger(NewEventLogger(&out))
			observe(fmt.Errorf("%s: %w", canary, tc.err))
			line := out.String()
			for _, forbidden := range []string{"SYNTHETIC", "controller.invalid", "192.0.2", "/secret", "forged", "control attempt ended"} {
				if strings.Contains(line, forbidden) {
					t.Fatal("unsafe observer output withheld")
				}
			}
			for _, field := range []string{"component=zedhubd", "event=control_attempt", "outcome=failure", "reason=" + tc.want, "detail=" + tc.want} {
				if !strings.Contains(line, field+" ") && !strings.HasSuffix(line, field+"\n") {
					t.Errorf("missing fixed field %s", field)
				}
			}
			if strings.Count(line, "\n") != 1 {
				t.Fatal("observer must emit one structured line")
			}
			observe(nil)
			if out.String() != line {
				t.Fatal("nil error emitted a failure")
			}
		})
	}
	if attemptLogger(nil) != nil {
		t.Fatal("nil writer must disable observation")
	}
}
