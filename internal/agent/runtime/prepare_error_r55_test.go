package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type unsafePreparationCode string

func (unsafePreparationCode) Error() string            { return "SYNTHETIC_SECRET_RAW_ENROLLMENT" }
func (e unsafePreparationCode) LocalErrorCode() string { return string(e) }

// AB-21/P1-12: both preparation paths must retain only approved machine codes,
// never the dependency error text or its unwrap chain.
func TestAB21_ManagedPreparationPreservesSafeCodes(t *testing.T) {
	for _, active := range []bool{false, true} {
		for _, code := range []string{"ENROLLMENT_FAILED", "NOT_ENROLLED", "CONTROLLER_UNREACHABLE", "TIMEOUT", "INVALID_ARGUMENT", "INTERNAL", "SYNTHETIC_SECRET_UNKNOWN_CODE"} {
			t.Run(fmt.Sprintf("active=%t/%s", active, code), func(t *testing.T) {
				calls := 0
				var borrowed []byte
				m := managedForTest(t, t.Context(), prepareFunc(func(_ context.Context, _, _ string, key []byte) error {
					borrowed = key
					calls++
					if active && calls == 1 {
						return nil
					}
					return fmt.Errorf("SYNTHETIC_SECRET_WRAPPER: %w", unsafePreparationCode(code))
				}), &fakeInstaller{}, &statusSession{})
				if active {
					if err := m.Up(t.Context(), "", "", ""); err != nil {
						t.Fatal(err)
					}
				}
				err := m.Up(t.Context(), "", managedNetworkID, "SYNTHETIC_SECRET_CREDENTIAL")
				if !errors.Is(err, ErrPrepareUp) {
					t.Fatal("preparation failure category lost")
				}
				assertManagedCredentialCleared(t, borrowed)
				for cause := err; cause != nil; cause = errors.Unwrap(cause) {
					if strings.Contains(fmt.Sprintf("%+v %#v", cause, cause), "SYNTHETIC_SECRET") {
						t.Fatal("raw dependency diagnostic retained")
					}
				}
				var coded interface{ LocalErrorCode() string }
				if code == "SYNTHETIC_SECRET_UNKNOWN_CODE" {
					if errors.As(err, &coded) {
						t.Fatal("unknown preparation code escaped")
					}
				} else if !errors.As(err, &coded) || coded.LocalErrorCode() != code {
					t.Errorf("local code lost: want %s, got %v", code, err)
				}
				if m.Snapshot().Running != active {
					t.Fatal("failure changed overlay lifetime")
				}
			})
		}
	}
}
