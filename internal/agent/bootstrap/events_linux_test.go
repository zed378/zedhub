//go:build linux

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/wg"
)

// AB-21: details identify typed causes without exporting dependency diagnostics.
func TestAB21_ApplyEventDetails(t *testing.T) {
	canary := "SYNTHETIC-U193-SECRET 100.64.99.99 2001:db8::193\nforged=true"
	for _, tc := range []struct {
		name, detail, reason string
		err                  error
	}{
		{"success", "none", "none", nil},
		{"unknown", "other", "failure", errors.New(canary)},
		{"text imitation", "other", "failure", errors.New("nft timeout wg_peer_remove route_remove context canceled")},
		{"canceled", "context_canceled", "canceled", context.Canceled},
		{"deadline", "context_deadline", "deadline", context.DeadlineExceeded},
		{"nft timeout", "nft_timeout", "deadline", errors.Join(filter.ErrTransactionUnknownOutcome, context.DeadlineExceeded)},
		{"nft canceled", "context_canceled", "canceled", errors.Join(filter.ErrTransactionUnknownOutcome, context.Canceled)},
		{"nft unknown", "nft_outcome_unknown", "failure", filter.ErrTransactionUnknownOutcome},
		{"nft failed", "nft_command_failed", "failure", filter.ErrTransactionFailed},
		{"nft readback", "nft_readback", "failure", filter.ErrReadbackMismatch},
		{"nft version", "nft_version", "failure", filter.ErrUnsupportedNFTVersion},
		{"nft probe", "nft_version_probe", "failure", filter.ErrNFTVersionProbeFailed},
		{"wg unknown", "wg_outcome_unknown", "failure", wg.ErrOutcomeUnknown},
		{"wg verification", "wg_verification", "failure", wg.ErrVerificationMismatch},
		{"wg isolation", "wg_isolation", "failure", wg.ErrIsolationFailed},
		{"filter unavailable", "filter_unavailable", "filter_unavailable", install.ErrFilterUnavailable},
		{"isolation failed", "isolation_failed", "isolation_failed", install.ErrFilterIsolationFailed},
		{"wrapped nft", "nft_command_failed", "filter_unavailable", errors.Join(install.ErrFilterUnavailable, filter.ErrTransactionFailed)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := tc.err
			if err != nil {
				err = fmt.Errorf("%s: %w", canary, err)
			}
			NewEventLogger(&out).Apply(err)
			line := out.String()
			for _, forbidden := range []string{"SYNTHETIC", "100.64.99.99", "2001:db8", "forged", "wg_peer_remove", "route_remove"} {
				if strings.Contains(line, forbidden) {
					t.Fatal("dependency diagnostic escaped (output withheld)")
				}
			}
			for _, want := range []string{"event=apply", "detail=" + tc.detail, "reason=" + tc.reason} {
				if !strings.Contains(line, want+" ") && !strings.HasSuffix(line, want+"\n") {
					t.Errorf("missing fixed field %s", want)
				}
			}
		})
	}
}

// AB-21: filter failures during startup and gate isolation retain safe details.
func TestAB21_FilterEventDetails(t *testing.T) {
	var out bytes.Buffer
	events := NewEventLogger(&out)
	events.Startup("dataplane", errors.Join(install.ErrFilterUnavailable, filter.ErrTransactionFailed))
	events.Gate(install.Status{IsolationFailed: true}, "apply_failed")
	for _, want := range []string{"detail=nft_command_failed", "detail=isolation_failed", "reason=filter_unavailable", "reason=isolation_failed", "state=unknown"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing fixed field %s", want)
		}
	}
}
