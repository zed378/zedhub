//go:build linux

package abuse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-21: the public daemon boundary logs a class without echoing its input path.
func TestAB21_AgentEventsStartupBoundary(t *testing.T) {
	var out bytes.Buffer
	canary := "SYNTHETIC-U170-CONFIG-PATH"
	err := bootstrap.Run(context.Background(), bootstrap.Options{ConfigPath: filepath.Join(t.TempDir(), canary), Stderr: &out})
	if !errors.Is(err, bootstrap.ErrConfig) {
		t.Fatal("missing configuration did not fail closed")
	}
	if strings.Contains(out.String(), canary) || !strings.Contains(out.String(), "phase=config") || !strings.Contains(out.String(), "outcome=failure") {
		t.Fatal("startup log missing safe failure class or exposed input (output withheld)")
	}
}

// AB-21: arbitrary error and state strings must never become log context.
func TestAB21_AgentEventsAllowlist(t *testing.T) {
	var out bytes.Buffer
	events := bootstrap.NewEventLogger(&out)
	canaries := []string{strings.Join([]string{"SYNTHETIC", "PRIVATE", "KEY", "U170"}, "-"), "zhpa" + "_SYNTHETIC_U170", strings.Join([]string{"SYNTHETIC", "TOKEN", "U170"}, "-"), "Basic " + "U170PASSWORD", "100.64.99.99", "2001:db8::170", "\nforged=true"}
	poison := strings.Join(canaries, " ")
	err := errors.New(poison)
	events.Startup(poison, err)
	events.Enrollment(err)
	events.Control(control.ClientStatus{State: control.ClientState(poison)})
	events.Gate(install.Status{GateOpen: false}, poison)
	events.Apply(err)
	events.Apply(fmt.Errorf("%s: %w", poison, agentnetmap.ErrConflictingDuplicate))
	events.Enrollment(nil)
	events.Control(control.ClientStatus{State: control.StateConnected})
	events.Gate(install.Status{GateOpen: true}, "apply")
	for _, canary := range canaries {
		if strings.Contains(out.String(), canary) {
			t.Fatal("AB-21 canary escaped into event log (output withheld)")
		}
	}
	for _, want := range []string{"component=zedhubd", "event=startup", "phase=unknown", "event=enrollment", "outcome=success", "state=connected", "state=open", "reason=unknown", "reason=conflicting_duplicate", "level=ERROR", "time="} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing safe event field %q", want)
		}
	}
	if got := len(strings.Split(strings.TrimSpace(out.String()), "\n")); got != 9 {
		t.Errorf("event count = %d, want 9", got)
	}
}

// AB-21: all observers share one serialization owner, even with a plain buffer.
func TestAB21_AgentEventsConcurrent(t *testing.T) {
	var out bytes.Buffer
	events := bootstrap.NewEventLogger(&out)
	var done sync.WaitGroup
	for range 8 {
		done.Go(func() {
			for range 20 {
				events.Control(control.ClientStatus{State: control.StateBackoff})
				events.Apply(context.DeadlineExceeded)
			}
		})
	}
	done.Wait()
	if got := len(strings.Split(strings.TrimSpace(out.String()), "\n")); got != 320 {
		t.Errorf("event count = %d, want 320", got)
	}
	bootstrap.NewEventLogger(nil).Apply(errors.New("SYNTHETIC-U170"))
}

// AB-10/21: failed containment must remain unknown; remote status text stays out.
func TestAB21_AgentEventsIsolationAndRemoteStatus(t *testing.T) {
	var out bytes.Buffer
	events := bootstrap.NewEventLogger(&out)
	events.Gate(install.Status{GateOpen: true}, "apply")
	events.Gate(install.Status{IsolationFailed: true}, "integrity")
	events.Gate(install.Status{IsolationFailed: true}, "integrity")
	events.Apply(status.Error(codes.ResourceExhausted, "SYNTHETIC-U170-REMOTE-SECRET\nforged=true"))
	if strings.Contains(out.String(), "SYNTHETIC") || strings.Contains(out.String(), "forged") || strings.Contains(out.String(), "state=closed") {
		t.Fatal("unsafe containment or remote error log (output withheld)")
	}
	if !strings.Contains(out.String(), "state=unknown") || !strings.Contains(out.String(), "reason=isolation_failed") || !strings.Contains(out.String(), "reason=resource_exhausted") {
		t.Fatal("missing safe failure classification")
	}
	if got := len(strings.Split(strings.TrimSpace(out.String()), "\n")); got != 3 {
		t.Errorf("event count = %d, want 3", got)
	}
}
