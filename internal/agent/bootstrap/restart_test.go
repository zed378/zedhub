package bootstrap

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
)

type rekeyedProcess struct {
	testProcess
	again bool
}

func (p rekeyedProcess) RestartWanted() bool { return p.again }

func restartDependencies(events *[]string, processes ...rekeyedProcess) dependencies {
	next := 0
	return dependencies{
		load:    func(string) (*config.Config, error) { return &config.Config{}, nil },
		acquire: func(string) (ownership, error) { return testLock{events}, nil },
		compose: func(context.Context, *config.Config, Options) (process, error) {
			*events = append(*events, "compose")
			if next == len(processes) {
				return nil, errors.New("composed too often")
			}
			p := processes[next]
			p.events = events
			next++
			return p, nil
		},
	}
}

func TestAB10_RekeyRestartsUnderTheSameLock(t *testing.T) {
	var events []string
	if err := run(t.Context(), Options{}, restartDependencies(&events, rekeyedProcess{again: true}, rekeyedProcess{})); err != nil {
		t.Fatal(err)
	}
	if want := []string{"compose", "run", "close", "compose", "run", "close", "release"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v", events)
	}
}

// Two processes must never hold the tunnel at the same time.
func TestAB10_FailedCloseNeverRestarts(t *testing.T) {
	var events []string
	first := rekeyedProcess{testProcess: testProcess{closeErr: errors.New("cleanup failed")}, again: true}
	if err := run(t.Context(), Options{}, restartDependencies(&events, first)); !errors.Is(err, ErrShutdown) {
		t.Fatalf("err = %v", err)
	}
	if want := []string{"compose", "run", "close"}; !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v", events)
	}
}
