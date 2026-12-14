package bootstrap

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

type testLock struct{ events *[]string }

func (l testLock) Release() error { *l.events = append(*l.events, "release"); return nil }

type testProcess struct {
	events   *[]string
	closeErr error
}

func (p testProcess) Run(context.Context) error { *p.events = append(*p.events, "run"); return nil }
func (p testProcess) Close(context.Context) error {
	*p.events = append(*p.events, "close")
	return p.closeErr
}

func TestAB10_CancellationDuringCompositionSkipsRun(t *testing.T) {
	for _, tc := range []struct {
		name     string
		closeErr error
		wantErr  error
		want     []string
	}{
		{"clean", nil, nil, []string{"close", "release"}},
		{"quarantined", errors.New("cleanup failed"), ErrShutdown, []string{"close"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var events []string
			d := dependencies{
				load:    func(string) (*config.Config, error) { return &config.Config{}, nil },
				acquire: func(string) (ownership, error) { return testLock{&events}, nil },
				compose: func(context.Context, *config.Config, Options) (process, error) {
					cancel()
					return testProcess{events: &events, closeErr: tc.closeErr}, nil
				},
			}
			err := run(ctx, Options{}, d)
			if !errors.Is(err, tc.wantErr) || errors.Is(err, ErrStartup) {
				t.Fatalf("shutdown result = %v, want %v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(events, tc.want) {
				t.Fatalf("events = %v, want %v", events, tc.want)
			}
		})
	}
}

func TestAB10_LockBeforeCompositionReleasedLast(t *testing.T) {
	var events []string
	d := dependencies{
		load: func(string) (*config.Config, error) {
			events = append(events, "load")
			return &config.Config{StateDir: "state"}, nil
		},
		acquire: func(string) (ownership, error) { events = append(events, "acquire"); return testLock{&events}, nil },
		compose: func(context.Context, *config.Config, Options) (process, error) {
			events = append(events, "compose")
			return testProcess{events: &events}, nil
		},
	}
	if err := run(context.Background(), Options{}, d); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, []string{"load", "acquire", "compose", "run", "close", "release"}) {
		t.Fatalf("order %v", events)
	}
}

func TestAB21_LockFailureCannotMutateOrExposeDependencyError(t *testing.T) {
	d := dependencies{
		load:    func(string) (*config.Config, error) { return &config.Config{}, nil },
		acquire: func(string) (ownership, error) { return nil, errors.New("SYNTHETIC_SECRET_LOCK") },
		compose: func(context.Context, *config.Config, Options) (process, error) {
			t.Fatal("composition after rejected lock")
			return nil, nil
		},
	}
	err := run(context.Background(), Options{}, d)
	if !errors.Is(err, ErrLock) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
		t.Fatalf("unsafe error %v", err)
	}
}

func TestAB10_FailedCleanupRetainsOwnership(t *testing.T) {
	var events []string
	d := dependencies{
		load:    func(string) (*config.Config, error) { return &config.Config{}, nil },
		acquire: func(string) (ownership, error) { return testLock{&events}, nil },
		compose: func(context.Context, *config.Config, Options) (process, error) {
			return testProcess{events: &events, closeErr: errors.New("SYNTHETIC_SECRET_CLOSE")}, nil
		},
	}
	if err := run(context.Background(), Options{}, d); !errors.Is(err, ErrShutdown) {
		t.Fatalf("error %v", err)
	}
	if !reflect.DeepEqual(events, []string{"run", "close"}) {
		t.Fatalf("ownership released during incomplete cleanup: %v", events)
	}
}

func TestAB10_CompositionFailureReleasesLock(t *testing.T) {
	var events []string
	d := dependencies{
		load:    func(string) (*config.Config, error) { return &config.Config{}, nil },
		acquire: func(string) (ownership, error) { return testLock{&events}, nil },
		compose: func(context.Context, *config.Config, Options) (process, error) {
			return nil, errors.New("SYNTHETIC_SECRET_COMPOSE")
		},
	}
	if err := run(context.Background(), Options{}, d); !errors.Is(err, ErrStartup) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
		t.Fatalf("error %v", err)
	}
	if !reflect.DeepEqual(events, []string{"release"}) {
		t.Fatalf("cleanup %v", events)
	}
}
