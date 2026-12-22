// Package identityreset removes the local enrollment identity so the node can
// enroll again as a new node (ADR-162).
package identityreset

import "errors"

// MarkerFileName exists from before the first removal until after the last one.
// The daemon refuses to start while it is present, so an interrupted reset can
// never continue with a mixture of old and new identity files (ADR-162).
const MarkerFileName = "identity-reset.pending"

var (
	// ErrUnsupported reports a platform without Linux state storage.
	ErrUnsupported = errors.New("identity reset: unsupported operating system")
	// ErrUnsafe reports an entry that the reset must not remove. Nothing was changed.
	ErrUnsafe = errors.New("identity reset: unexpected entry in state directory")
	// ErrIncomplete reports a reset that may have removed files; run it again.
	ErrIncomplete = errors.New("identity reset: incomplete")
)
