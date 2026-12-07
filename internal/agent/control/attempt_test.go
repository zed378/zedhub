package control

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB21_KeepaliveRateCapCategory(t *testing.T) {
	var s keepaliveState
	now := time.Unix(100, 0)
	if err := s.accept(false, now); err == nil || AttemptCategory(err) != "other" {
		t.Fatalf("ordering violation misclassified as rate cap: %v", err)
	}
	for i := 0; i < 6; i++ {
		if err := s.accept(true, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("keepalive %d rejected: %v", i+1, err)
		}
	}
	err := s.accept(true, now.Add(59*time.Second))
	if err == nil || AttemptCategory(err) != "keepalive_cap" || AttemptCategory(fmt.Errorf("synthetic: %w", err)) != "keepalive_cap" {
		t.Fatalf("rate cap category = %q for %v, want keepalive_cap", AttemptCategory(err), err)
	}
	if got := AttemptCategory(errors.New("keepalive_cap")); got != "other" {
		t.Fatalf("untrusted error text selected category: %q", got)
	}
	if err := s.accept(true, now.Add(time.Minute)); err != nil {
		t.Fatalf("keepalive at rolling-window boundary rejected: %v", err)
	}
}

// AB-21: diagnostics classify identity and status, never dependency text.
func TestAB21_AttemptCategories(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		err        error
	}{
		{"unknown", "other", errors.New("tls_error dial_failed auth_failed version_refused stream_closed")},
		{"canceled", "canceled", context.Canceled},
		{"rpc canceled", "canceled", status.Error(codes.Canceled, "SYNTHETIC_CANARY")},
		{"tls", "tls_error", &tls.CertificateVerificationError{Err: errors.New("SYNTHETIC_CANARY")}},
		{"dial", "dial_failed", sanitizeTransportError("dial control", errors.New("SYNTHETIC_CANARY"))},
		{"proxy", "dial_failed", ErrProxyConnectFailed},
		{"auth", "auth_failed", status.Error(codes.Unauthenticated, "SYNTHETIC_CANARY")},
		{"denied", "auth_failed", status.Error(codes.PermissionDenied, "SYNTHETIC_CANARY")},
		{"version", "version_refused", controlproto.ErrUnsupportedVersion},
		{"eof", "stream_closed", io.EOF},
		{"stream", "stream_closed", errControlStreamClosed},
		{"unavailable", "dial_failed", status.Error(codes.Unavailable, "SYNTHETIC_CANARY")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := AttemptCategory(fmt.Errorf("SYNTHETIC_CANARY: %w", tc.err)); got != tc.want {
				t.Errorf("category = %s, want %s", got, tc.want)
			}
		})
	}
}
