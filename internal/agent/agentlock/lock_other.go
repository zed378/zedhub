//go:build !linux && !windows && !darwin

package agentlock

// Acquire refuses non-Linux hosts without touching state (P1-10, ADR-111).
func Acquire(_ string) (*Lock, error) { return nil, ErrUnsupported }
