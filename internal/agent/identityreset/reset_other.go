//go:build !linux && !windows && !darwin

package identityreset

// Reset is available only where the agent stores its identity (ADR-038).
func Reset(string) error { return ErrUnsupported }

// Pending is available only where the agent stores its identity (ADR-038).
func Pending(string) (bool, error) { return false, ErrUnsupported }
