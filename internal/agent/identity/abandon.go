package identity

import "errors"

// ErrEnrolled refuses explicit pending abandonment after identity publication
// (ADR-117). Ordinary matching completion cleanup uses RemovePending instead.
var ErrEnrolled = errors.New("enrolled node cannot abandon pending enrollment")
