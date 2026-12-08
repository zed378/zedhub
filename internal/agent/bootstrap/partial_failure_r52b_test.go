package bootstrap

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

// ADR-111/AB-10/AB-21: a partial composition must be contained before releasing
// exclusion, even when its error was induced by hostile configuration.
func TestAB10_AB21_PartialCompositionFailureContainsBeforeRelease(t *testing.T) {
	for _, cleanupFails := range []bool{false, true} {
		name := "contained"
		if cleanupFails {
			name = "quarantined"
		}
		t.Run(name, func(t *testing.T) {
			var events []string
			var closeErr error
			if cleanupFails {
				closeErr = errors.New("SYNTHETIC_R52B_CLEANUP_CANARY")
			}
			d := dependencies{
				load: func(string) (*config.Config, error) { return &config.Config{}, nil },
				acquire: func(string) (ownership, error) {
					events = append(events, "acquire")
					return testLock{&events}, nil
				},
				compose: func(context.Context, *config.Config, Options) (process, error) {
					events = append(events, "compose")
					return testProcess{events: &events, closeErr: closeErr}, errors.New("SYNTHETIC_R52B_COMPOSITION_CANARY")
				},
			}
			err := run(t.Context(), Options{}, d)
			if !errors.Is(err, ErrStartup) || errors.Is(err, ErrShutdown) != cleanupFails {
				t.Fatal("partial composition returned the wrong failure category")
			}
			if strings.Contains(err.Error(), "CANARY") {
				t.Fatal("partial composition disclosed a dependency diagnostic")
			}
			want := []string{"acquire", "compose", "close"}
			if !cleanupFails {
				want = append(want, "release")
			}
			if !reflect.DeepEqual(events, want) {
				t.Fatalf("partial composition ownership order = %v, want %v", events, want)
			}
		})
	}
}

// ADR-111/AB-10: cancellation immediately after taking exclusion must release
// it without composing host-mutating components or opening a control session.
func TestAB10_CancellationAfterLockDoesNotCompose(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var events []string
	d := dependencies{
		load: func(string) (*config.Config, error) { return &config.Config{}, nil },
		acquire: func(string) (ownership, error) {
			events = append(events, "acquire")
			cancel()
			return testLock{&events}, nil
		},
		compose: func(context.Context, *config.Config, Options) (process, error) {
			t.Fatal("composition admitted after cancellation")
			return nil, nil
		},
	}
	if err := run(ctx, Options{}, d); err != nil {
		t.Fatal(err)
	}
	if want := []string{"acquire", "release"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("canceled startup ownership order = %v, want %v", events, want)
	}
}
