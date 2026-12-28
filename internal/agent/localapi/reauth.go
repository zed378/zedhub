package localapi

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/diag"
)

// ReauthRequest asks an enrolled agent for new node and disco keys (ADR-208).
// Exactly one of PreauthKey, Login and RotateOnly is set. The node keeps its
// controller and network, so a request names neither.
type ReauthRequest struct {
	PreauthKey string
	Login      bool
	NewCode    bool
	// RotateOnly changes the keys of a node that is not expired and keeps its expiry.
	RotateOnly bool
}

// Valid reports whether the request names one way to prove its right.
func (r ReauthRequest) Valid() bool {
	ways := 0
	for _, set := range []bool{r.PreauthKey != "", r.Login, r.RotateOnly} {
		if set {
			ways++
		}
	}
	return ways == 1 && (r.Login || !r.NewCode) && len(r.PreauthKey) <= MaxPreauthKeyBytes
}

// String redacts the pre-auth key (AB-21).
func (ReauthRequest) String() string { return diag.Redacted }

// GoString redacts the pre-auth key in Go-syntax formatting (AB-21).
func (ReauthRequest) GoString() string { return diag.Redacted }

// Format redacts the pre-auth key across all fmt verbs (AB-21).
func (ReauthRequest) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }

// LogValue redacts the pre-auth key in slog output (AB-21).
func (ReauthRequest) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }
