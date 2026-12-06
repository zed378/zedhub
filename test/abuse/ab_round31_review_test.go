package abuse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/controller/serve"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ADR-113 requires enforcement in the daemon too: a local socket client need
// not use the CLI normalizer. Rejected input must not create a pending binding
// or transmit a credential (AB-01, AB-21).
func TestAB01_AB21_Round31ReviewDaemonControllerSyntax(t *testing.T) {
	for index, raw := range []string{
		"https://controller.example#",
		"https://controller.example?",
		"http://controller.example",
		"https://synthetic-user:synthetic-canary@controller.example",
		"https://controller.example/path",
	} {
		t.Run(fmt.Sprintf("case-%d", index), func(t *testing.T) {
			store := &enrollFlowStore{}
			calls := 0
			p := newEnrollFlow(t, store, &enrollFlowInitial{}, func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
				calls++
				return nil, errors.New("synthetic-canary")
			})
			key := validEnrollFlowKey(t)
			err := p.PrepareUp(t.Context(), raw, enrollFlowNetwork, key)
			if !errors.Is(err, enrollflow.ErrInvalidBinding) {
				t.Errorf("daemon syntax rejection = %v; want ErrInvalidBinding", err)
			}
			if calls != 0 || store.pending != nil {
				t.Errorf("invalid controller input reached enrollment: calls=%d pending=%t", calls, store.pending != nil)
			}
			if !bytes.Equal(key, make([]byte, len(key))) {
				t.Error("rejected request retained credential bytes")
			}
			if err != nil && strings.Contains(err.Error(), "synthetic-canary") {
				t.Error("dependency diagnostic escaped")
			}
		})
	}
}

// AB-01/ADR-117: a blocked controller reply cannot race a pending-file discard.
// Join the owned enrollment worker before inspecting any state it may mutate.
func TestAB01_Round31ReviewAbandonDuringEnrollment(t *testing.T) {
	store := &enrollFlowStore{}
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	p := newEnrollFlow(t, store, &enrollFlowInitial{}, func(ctx context.Context, _ control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		close(started)
		select {
		case <-release:
			return nil, errors.New("synthetic enrollment refusal")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // Initial test budget, not a product limit.
	key := validEnrollFlowKey(t)
	go func() { done <- p.PrepareUp(ctx, "", enrollFlowNetwork, key) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, enrollflow.ErrEnrollment) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("enrollment worker returned unexpected result: %v", err)
		}
		if store.pending == nil || !bytes.Equal(key, make([]byte, len(key))) {
			t.Error("busy abandonment lost pending state or retained credential bytes")
		}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("enrollment did not start")
	}
	if err := p.AbandonPending(t.Context()); !errors.Is(err, enrollflow.ErrEnrollmentBusy) {
		t.Errorf("active enrollment abandonment = %v; want ErrEnrollmentBusy", err)
	}
	close(release)
}

// AB-21: both gRPC status text and wrapped dependency diagnostics are hostile;
// event attributes must remain fixed categories even for rejection callbacks.
func TestAB21_Round31ReviewControllerEvents(t *testing.T) {
	const canary = "synthetic-round31-secret-canary"
	var out bytes.Buffer
	events := serve.NewEventLogger(&out)
	for _, err := range []error{
		fmt.Errorf("%s: %w", canary, context.Canceled),
		status.Error(codes.PermissionDenied, canary),
		errors.New(canary),
	} {
		events.Start(err)
		events.Listen(err)
		events.Publish(err)
		events.StreamClose(err)
	}
	events.Rejection(canary, canary)
	if strings.Contains(out.String(), canary) {
		t.Fatal("controller event leaked hostile diagnostic")
	}
	for _, category := range []string{"reason=canceled", "reason=permission_denied", "reason=failure", "event=unknown", "reason=unknown"} {
		if !strings.Contains(out.String(), category) {
			t.Errorf("missing fixed event category %s", category)
		}
	}
}
