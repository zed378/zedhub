package localapi

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/diag"
)

// PendingError carries an enroll_pending result from the enrollment to the local
// API. Diagnostics never show the login code (AB-21).
type PendingError struct {
	Reason             string
	UserCode           string
	LoginOrigin        string
	MachineFingerprint string
	ExpiresAtUnix      int64
}

func (e *PendingError) Error() string {
	if e == nil {
		return "agent: enrollment pending"
	}
	switch e.Reason {
	case "login", "approval", "rejected", "expired":
		return "agent: enrollment pending: " + e.Reason
	default:
		return "agent: enrollment pending"
	}
}

func (e *PendingError) String() string               { return e.Error() }
func (e *PendingError) GoString() string             { return diag.Redacted }
func (e *PendingError) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, e.Error()) }
func (e *PendingError) MarshalText() ([]byte, error) { return []byte(e.Error()), nil }
func (e *PendingError) LogValue() slog.Value         { return slog.StringValue(e.Error()) }
