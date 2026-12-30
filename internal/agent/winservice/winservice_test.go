//go:build windows

package winservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type outcome struct {
	specific bool
	code     uint32
}

func execute(h *handler) (chan svc.ChangeRequest, chan svc.Status, chan outcome) {
	requests, status, result := make(chan svc.ChangeRequest), make(chan svc.Status, 16), make(chan outcome, 1)
	go func() {
		specific, code := h.Execute([]string{Name, "--config", `C:\other.json`}, requests, status)
		result <- outcome{specific, code}
	}()
	return requests, status, result
}

func TestServiceStops(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		synctest.Test(t, func(t *testing.T) {
			requests, status, result := execute(&handler{diagnostics: io.Discard, main: func(ctx context.Context, _ io.Writer) int {
				<-ctx.Done()
				time.Sleep(time.Second)
				return 0
			}})
			if s := <-status; s.State != svc.StartPending {
				t.Fatalf("first state %v", s)
			}
			if s := <-status; s.State != svc.Running || s.Accepts != svc.AcceptStop|svc.AcceptShutdown {
				t.Fatalf("second state %v", s)
			}
			requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
			if s := <-status; s.State != svc.Running {
				t.Fatalf("interrogated state %v", s)
			}
			requests <- svc.ChangeRequest{Cmd: cmd}
			if s := <-status; s.State != svc.StopPending || s.Accepts != 0 || s.WaitHint != 25_000 {
				t.Fatalf("stopping state %v", s)
			}
			// Windows can ask again while the agent cleans up.
			requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
			if s := <-status; s.State != svc.StopPending {
				t.Fatalf("interrogated state %v", s)
			}
			if got := <-result; got != (outcome{}) {
				t.Fatalf("result %+v", got)
			}
		})
	}
}

// Recovery starts the agent again only when it reports a failure.
func TestServiceReportsFailure(t *testing.T) {
	for _, code := range []int{1, 2, -1} {
		_, _, result := execute(&handler{diagnostics: io.Discard, main: func(context.Context, io.Writer) int { return code }})
		if got := <-result; !got.specific || got.code == 0 {
			t.Fatalf("exit code %d became %+v", code, got)
		}
	}
}

type fakeLog struct {
	lines []string
	err   error
}

func (l *fakeLog) add(level, message string) error {
	l.lines = append(l.lines, level+" "+message)
	return l.err
}
func (l *fakeLog) Info(_ uint32, m string) error    { return l.add("info", m) }
func (l *fakeLog) Warning(_ uint32, m string) error { return l.add("warning", m) }
func (l *fakeLog) Error(_ uint32, m string) error   { return l.add("error", m) }

func TestEventWriter(t *testing.T) {
	log := &fakeLog{err: errors.New("log is full")}
	w := &eventWriter{log: log}
	for _, line := range []string{
		"time=x level=INFO msg=a\n", "time=x level=WARN msg=b\n", "time=x level=ERROR msg=c\n",
		"zedhubd: invalid agent configuration\n", "\n", "nul\x00 and \xff\n", strings.Repeat("é", eventMax),
	} {
		if n, err := w.Write([]byte(line)); n != len(line) || err != nil {
			t.Fatalf("write: %d, %v", n, err)
		}
	}
	want := []string{
		"info time=x level=INFO msg=a", "warning time=x level=WARN msg=b", "error time=x level=ERROR msg=c",
		"error zedhubd: invalid agent configuration", "error nul and ?", "error " + strings.Repeat("é", eventMax/2),
	}
	if !slices.Equal(log.lines, want) {
		t.Fatalf("entries %.200q", log.lines)
	}
}

func TestServiceSettings(t *testing.T) {
	c := serviceConfig()
	// An empty account means LocalSystem.
	if c.ServiceStartName != "" || c.Password != "" || c.StartType != mgr.StartAutomatic || c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
		t.Fatalf("config %+v", c)
	}
	actions := recovery()
	for i, a := range actions {
		if a.Type != mgr.ServiceRestart || a.Delay <= 0 || i > 0 && a.Delay < actions[i-1].Delay {
			t.Fatalf("recovery %+v", actions)
		}
	}
}

type fakeService struct {
	states   []svc.State
	controls int
	err      error
}

func (f *fakeService) Query() (svc.Status, error) {
	s := f.states[0]
	if len(f.states) > 1 {
		f.states = f.states[1:]
	}
	return svc.Status{State: s}, nil
}

func (f *fakeService) Control(svc.Cmd) (svc.Status, error) {
	f.controls++
	return svc.Status{}, f.err
}

func TestStop(t *testing.T) {
	for name, tc := range map[string]struct {
		service  fakeService
		controls int
		want     error
	}{
		"already stopped": {fakeService{states: []svc.State{svc.Stopped}}, 0, nil},
		"running":         {fakeService{states: []svc.State{svc.Running, svc.StopPending, svc.StopPending, svc.Stopped}}, 1, nil},
		"starting": {fakeService{states: []svc.State{svc.StartPending, svc.Running, svc.Stopped},
			err: windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL}, 2, nil},
		"stuck":  {fakeService{states: []svc.State{svc.Running, svc.StopPending}}, 1, ErrBusy},
		"denied": {fakeService{states: []svc.State{svc.Running}, err: windows.ERROR_ACCESS_DENIED}, 1, ErrDenied},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if err := stop(t.Context(), &tc.service, 30*time.Second); !errors.Is(err, tc.want) || tc.service.controls != tc.controls {
					t.Fatalf("stop: %v after %d requests", err, tc.service.controls)
				}
			})
		})
	}
}

func TestAB21_FailureHidesTheCause(t *testing.T) {
	for cause, want := range map[error]error{
		windows.ERROR_ACCESS_DENIED: ErrDenied, windows.ERROR_SERVICE_EXISTS: ErrExists,
		windows.ERROR_SERVICE_DOES_NOT_EXIST: ErrMissing, windows.ERROR_INVALID_PARAMETER: ErrFailed,
	} {
		if err := failure(fmt.Errorf("MARKER: %w", cause)); !errors.Is(err, want) || strings.Contains(err.Error(), "MARKER") {
			t.Errorf("%v became %v", cause, err)
		}
	}
}
