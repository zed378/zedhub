//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
)

type canceledCauseApplier struct{ err error }

func (a canceledCauseApplier) ApplyView(ctx context.Context, _ agentnetmap.CandidateView) error {
	if a.err != nil {
		return a.err
	}
	return ctx.Err()
}

// AB-21: diagnostic cause plumbing must preserve the original reason/result.
func TestAB21_ApplyCancellationPreservesReason(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(control.ErrCauseShutdown)
	var out bytes.Buffer
	a := observedApplier{ViewApplier: canceledCauseApplier{err: filter.ErrTransactionFailed}, status: func() install.Status { return install.Status{} }, events: NewEventLogger(&out)}
	if err := a.ApplyView(ctx, agentnetmap.CandidateView{}); err != filter.ErrTransactionFailed {
		t.Fatal("apply result changed")
	}
	if !strings.Contains(out.String(), "reason=failure") || !strings.Contains(out.String(), "detail=cause_shutdown") {
		t.Fatal("cause plumbing changed the original reason")
	}
}
func (canceledCauseApplier) OnIntegrityError(context.Context, error) {}

// AB-21: a caller-supplied cause must never become free-form event detail.
func TestAB21_ApplyCancellationCanary(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("SYNTHETIC_U213_SECRET 192.0.2.213\nforged=true"))
	var out bytes.Buffer
	a := observedApplier{ViewApplier: canceledCauseApplier{}, status: func() install.Status { return install.Status{} }, events: NewEventLogger(&out)}
	if err := a.ApplyView(ctx, agentnetmap.CandidateView{}); !errors.Is(err, context.Canceled) {
		t.Fatal("apply result changed")
	}
	if !strings.Contains(out.String(), "detail=context_canceled") || strings.Contains(out.String(), "SYNTHETIC") || strings.Contains(out.String(), "192.0.2") || strings.Contains(out.String(), "forged") {
		t.Fatal("unsafe cancellation diagnostic; output withheld")
	}
}

// AB-21: classification follows sentinel identity, never matching cause text.
func TestAB21_ApplyCancellationCategories(t *testing.T) {
	for _, cause := range []error{control.ErrCauseStreamClosed, control.ErrCauseReconnect, control.ErrCauseApplyFailed, control.ErrCauseShutdown, control.ErrCauseViewRevoked, control.ErrCauseInstallerTeardown, control.ErrCauseRequestCanceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			cancel(cause)
			var out bytes.Buffer
			a := observedApplier{ViewApplier: canceledCauseApplier{}, status: func() install.Status { return install.Status{} }, events: NewEventLogger(&out)}
			if err := a.ApplyView(ctx, agentnetmap.CandidateView{}); !errors.Is(err, context.Canceled) {
				t.Fatal("apply result changed")
			}
			if !strings.Contains(out.String(), "detail="+cause.Error()) || !strings.Contains(out.String(), "reason=canceled") {
				t.Fatal("missing fixed cancellation category")
			}
			if got := eventErrorDetail(errors.Join(context.Canceled, errors.New(cause.Error()))); got != "context_canceled" {
				t.Fatal("cause text impersonated a sentinel")
			}
		})
	}
}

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
		{"refused version, close failed", "nft_version", "filter_unavailable", errors.Join(install.ErrFilterUnavailable, filter.ErrUnsupportedNFTVersion, filter.ErrTransactionFailed)},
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
