package store

import "fmt"

const (
	// MaxNameLen bounds network and node names in bytes (initial value).
	MaxNameLen = 64
	// DefaultNodeKeyLifetimeSeconds is 180 days (initial value, ADR-006).
	DefaultNodeKeyLifetimeSeconds = int64(180 * 24 * 60 * 60)
	// MaxPreAuthLifetimeSeconds is the longest life of a pre-auth key (ADR-032).
	MaxPreAuthLifetimeSeconds = int64(24 * 60 * 60)
)

// ValidateName checks a network or node name. A name must not look like an ID,
// because host commands accept both in one argument.
func ValidateName(name string) error {
	if name == "" || len(name) > MaxNameLen || LooksLikeUUID(name) {
		return fmt.Errorf("%w: invalid name", ErrInvalidInput)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && (i == 0 || (c != '-' && c != '_' && c != '.')) {
			return fmt.Errorf("%w: invalid name", ErrInvalidInput)
		}
	}
	return nil
}

// LooksLikeUUID reports the shape of a UUID in any letter case.
func LooksLikeUUID(s string) bool {
	if len(s) != CanonicalIDLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
