package enrollflow

import "github.com/zed378/zedhub/internal/agent/control"

// ResolveControllerURL joins configured, durable and requested addresses without
// allowing any of them to redirect another binding (ADR-113, AB-01, AB-21).
// Callers handling legacy unbound records require a configured address first.
func ResolveControllerURL(configured, stored, requested string) (string, error) {
	origin := ""
	for _, raw := range []string{configured, stored, requested} {
		if raw == "" {
			continue
		}
		ep, err := control.ParseControllerURL(raw)
		if err != nil {
			return "", codedError{sentinel: ErrInvalidBinding, code: "INVALID_ARGUMENT"}
		}
		if origin != "" && origin != ep.Origin {
			return "", codedError{sentinel: ErrControllerMismatch, code: "INVALID_ARGUMENT"}
		}
		origin = ep.Origin
	}
	if origin == "" {
		return "", codedError{sentinel: ErrInvalidBinding, code: "INVALID_ARGUMENT"}
	}
	return origin, nil
}
