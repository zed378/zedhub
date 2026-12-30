//go:build windows

// Package winservice runs the agent under the Windows service manager and
// installs or removes that service (ADR-218).
package winservice

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// Name is the name of the service and of its source in the event log.
const Name = "zedhubd"

var (
	// ErrDenied reports a prompt without administrator rights.
	ErrDenied = errors.New("winservice: administrator rights required")
	// ErrExists reports that the service is already installed.
	ErrExists = errors.New("winservice: service already exists")
	// ErrMissing reports that there is no service to remove.
	ErrMissing = errors.New("winservice: service is not installed")
	// ErrBusy reports a service that did not stop in time. Nothing was removed.
	ErrBusy = errors.New("winservice: service did not stop")
	// ErrFailed reports any other refusal of Windows.
	ErrFailed = errors.New("winservice: service manager operation failed")
)

const (
	// stopWait covers the two 10 s shutdown budgets of ADR-145 (initial value).
	stopWait  = 25 * time.Second
	stopPoll  = 200 * time.Millisecond
	resetTime = 24 * time.Hour

	eventID = 1
	// eventMax keeps an entry below the 31,839 characters that Windows accepts.
	eventMax = 8 << 10
)

// Main runs the agent until ctx ends and returns its exit code.
type Main func(ctx context.Context, diagnostics io.Writer) int

// Run serves the service manager until the agent ends.
func Run(main Main) error {
	diagnostics := io.Discard
	// The agent must also run without the event log.
	if log, err := eventlog.Open(Name); err == nil {
		defer func() { _ = log.Close() }()
		diagnostics = &eventWriter{log: log}
	}
	if err := svc.Run(Name, &handler{main: main, diagnostics: diagnostics}); err != nil {
		return ErrFailed
	}
	return nil
}

type handler struct {
	main        Main
	diagnostics io.Writer
}

// Execute ignores the arguments of the start request: only the installed command
// line decides which configuration a SYSTEM process reads.
func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- h.main(ctx, h.diagnostics) }()

	current := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- current
	for {
		select {
		case code := <-done:
			status <- svc.Status{State: svc.StopPending}
			if code != 0 {
				return true, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- current
			case svc.Stop, svc.Shutdown:
				current = svc.Status{State: svc.StopPending, WaitHint: uint32(stopWait / time.Millisecond)}
				status <- current
				cancel()
			}
		}
	}
}

type eventLog interface {
	Info(id uint32, message string) error
	Warning(id uint32, message string) error
	Error(id uint32, message string) error
}

// eventWriter turns each line of the agent into one entry of the event log.
type eventWriter struct {
	mu  sync.Mutex
	log eventLog
}

// Write never fails: a full event log must not stop the agent.
func (w *eventWriter) Write(p []byte) (int, error) {
	message := strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(string(p), "\x00", ""), "?"))
	if message == "" {
		return len(p), nil
	}
	if len(message) > eventMax {
		message = strings.ToValidUTF8(message[:eventMax], "")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case strings.Contains(message, "level=INFO "), strings.Contains(message, "level=DEBUG "):
		_ = w.log.Info(eventID, message)
	case strings.Contains(message, "level=WARN "):
		_ = w.log.Warning(eventID, message)
	default: // Lines without a level are messages about a failed start.
		_ = w.log.Error(eventID, message)
	}
	return len(p), nil
}

func serviceConfig() mgr.Config {
	return mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  "Zedhub node agent",
		Description:  "Connects this computer to its Zedhub network.",
		Dependencies: []string{"Tcpip", "nsi"},
	}
}

// recovery restarts a failed agent. The last delay repeats, so a permanent fault
// does not fill the event log.
func recovery() []mgr.RecoveryAction {
	return []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}
}

// Install registers the program as a service of LocalSystem that starts with
// Windows. It does not start it. On an error nothing stays behind.
func Install(program string, args ...string) (err error) {
	manager, err := mgr.Connect()
	if err != nil {
		return failure(err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.CreateService(Name, program, serviceConfig(), args...)
	if err != nil {
		return failure(err)
	}
	defer func() {
		if err != nil {
			_ = service.Delete()
		}
		_ = service.Close()
	}()
	if err := service.SetRecoveryActions(recovery(), uint32(resetTime/time.Second)); err != nil {
		return failure(err)
	}
	// The agent reports its own errors as a stop with an exit code, not a crash.
	if err := service.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return failure(err)
	}
	// An interrupted removal can leave the source, and installing it again fails.
	_ = eventlog.Remove(Name)
	if err := eventlog.InstallAsEventCreate(Name, eventlog.Info|eventlog.Warning|eventlog.Error); err != nil {
		return failure(err)
	}
	return nil
}

// Uninstall stops and removes the service and its event source.
func Uninstall(ctx context.Context) error {
	manager, err := mgr.Connect()
	if err != nil {
		return failure(err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(Name)
	if err != nil {
		return failure(err)
	}
	defer func() { _ = service.Close() }()
	if err := stop(ctx, service, stopWait+5*time.Second); err != nil {
		return err
	}
	if err := service.Delete(); err != nil {
		return failure(err)
	}
	// A source without a service does no harm, and Install replaces it.
	_ = eventlog.Remove(Name)
	return nil
}

type controlled interface {
	Query() (svc.Status, error)
	Control(svc.Cmd) (svc.Status, error)
}

func stop(ctx context.Context, service controlled, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(stopPoll)
	defer tick.Stop()
	for {
		status, err := service.Query()
		if err != nil {
			return failure(err)
		}
		switch status.State {
		case svc.Stopped:
			return nil
		case svc.StopPending:
		default:
			// A service that is starting refuses for a moment, and one that has
			// just ended is seen by the next query.
			if _, err := service.Control(svc.Stop); errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				return ErrDenied
			}
		}
		select {
		case <-ctx.Done():
			return ErrBusy
		case <-tick.C:
		}
	}
}

func failure(err error) error {
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return ErrDenied
	case errors.Is(err, windows.ERROR_SERVICE_EXISTS), errors.Is(err, windows.ERROR_DUPLICATE_SERVICE_NAME):
		return ErrExists
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return ErrMissing
	default:
		return ErrFailed
	}
}
