package control

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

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
