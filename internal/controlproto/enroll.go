package controlproto

import (
	"fmt"
	"net/url"
	"strings"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"

	"github.com/zed378/zedhub/internal/joincode"
)

// ValidateEnrollPending checks the answer for a device that is not a node yet.
// The device prints the code and the origin, so both have a strict form.
func ValidateEnrollPending(msg *controlv1.EnrollPending) error {
	if msg == nil {
		return fmt.Errorf("%w: nil enroll_pending", ErrMalformedMessage)
	}
	if hasUnknownFields(msg.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	login, open := false, false
	switch msg.State {
	case controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN:
		login, open = true, true
	case controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL:
		open = true
	case controlv1.EnrollPendingState_ENROLL_PENDING_STATE_REJECTED, controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED:
	default:
		return fmt.Errorf("%w: enroll_pending state", ErrInvalidField)
	}
	if open != (msg.ExpiresAtUnixS > 0) || msg.ExpiresAtUnixS < 0 {
		return fmt.Errorf("%w: enroll_pending expiry", ErrInvalidField)
	}
	if msg.UserCode != "" && (!login || !joincode.IsCanonical(msg.UserCode)) {
		return fmt.Errorf("%w: enroll_pending code", ErrInvalidField)
	}
	if login != isLoginOrigin(msg.LoginOrigin) || (!login && msg.LoginOrigin != "") {
		return fmt.Errorf("%w: enroll_pending origin", ErrInvalidField)
	}
	return nil
}

// isLoginOrigin accepts https://host[:port] in printable ASCII and nothing else.
func isLoginOrigin(raw string) bool {
	if len(raw) > MaxLoginOriginBytes {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] > '~' {
			return false
		}
	}
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && raw == "https://"+u.Host && !strings.ContainsAny(u.Host, "@%")
}
