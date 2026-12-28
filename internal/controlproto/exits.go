package controlproto

import (
	"fmt"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ExitNodesMinor is the first protocol 1.x that carries exit nodes (ADR-216).
const ExitNodesMinor = 6

// HasExits reports whether a filter carries anything about exit nodes.
func HasExits(f *controlv1.PolicyFilter) bool {
	return len(f.GetInboundExitRules()) != 0 || len(f.GetOutboundExitRules()) != 0
}

// ValidateExitFields checks the version only. ValidatePolicyFilter checks the
// rules, as it does for the rules between devices.
func ValidateExitFields(f *controlv1.PolicyFilter, minor uint32) error {
	if HasExits(f) && minor < ExitNodesMinor {
		return fmt.Errorf("%w: exit nodes require protocol 1.6", ErrMalformedMessage)
	}
	return nil
}
