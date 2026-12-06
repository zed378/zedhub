//go:build linux

package abuse

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/cli/localclient"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type u201Socket struct {
	*localapi.Server
	ready chan struct{}
}

func (s u201Socket) Serve(ctx context.Context) error { close(s.ready); return s.Server.Serve(ctx) }

// ADR-117: stop after durable enrollment so this test creates no host overlay.
type u201Preparer struct{ *enrollflow.Preparer }

func (p u201Preparer) PrepareUp(ctx context.Context, url, network string, key []byte) error {
	if err := p.Preparer.PrepareUp(ctx, url, network, key); err != nil {
		return err
	}
	return errors.New("synthetic bind stop")
}

func TestAB01_AB21_AbandonDaemonSocketFreshEnrollment(t *testing.T) {
	if localControlUnprivileged(t) {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	store := &abandonPendingStore{}
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	var operations [][]byte
	p, err := enrollflow.New(enrollflow.Config{ControllerURL: enrollFlowController, ControllerID: enrollFlowControllerID, RootCAs: x509.NewCertPool(), Identity: id, IdentityStore: store, ProtectedRecord: &enrollFlowInitial{store: &store.enrollFlowStore}, Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		operations = append(operations, append([]byte(nil), c.ClientOpID...))
		if len(operations) == 1 {
			return nil, errors.New("SYNTHETIC_SECRET_enroll")
		}
		return enrollFlowReply(enrollFlowNetwork), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := agentruntime.NewManaged(ctx, &agentruntime.Runtime{}, u201Preparer{p})
	if err != nil {
		t.Fatal(err)
	}
	h := &daemon.ForwardingHandler{}
	path := filepath.Join(traversableTempDir(t), "zedhub", "agent.sock")
	server, err := localapi.NewServer(localapi.Config{Path: path, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, h)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	s, err := daemon.NewSupervisor(daemon.SupervisorConfig{Runtime: m, Socket: u201Socket{server, ready}, Handler: h})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Bind(s, lifecycle.Dependencies{}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	joined := false
	defer func() {
		cancel()
		if !joined {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("daemon did not serve")
	}
	client := localclient.Client{}
	for _, abandon := range []bool{false, true, true} {
		_, err := client.Call(ctx, path, "up", localapi.UpRequest{NetworkID: enrollFlowNetwork, PreauthKey: string(validEnrollFlowKey(t)), AbandonPending: abandon})
		if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Fatal("unsafe enrollment result")
		}
	}
	// Join every handler before inspecting its fake store (Linux -race).
	cancel()
	runErr := <-done
	joined = true
	if runErr != nil {
		t.Fatal(runErr)
	}
	if len(operations) != 2 || bytes.Equal(operations[0], operations[1]) || store.record == nil || store.pending != nil {
		t.Fatal("abandonment did not replace failed operation and preserve enrolled identity")
	}

	// AB-20: also prove ordinary users cannot bind the daemon socket, without skips.
	dir := traversableTempDir(t)
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "abandon.test")
	if err := os.WriteFile(child, binary, 0o755); err != nil {
		t.Fatal(err)
	} // #nosec G306 -- AB-20 copied test must execute as nobody.
	childCtx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	cmd := exec.CommandContext(childCtx, child, "-test.run=^TestAB01_AB21_AbandonDaemonSocketFreshEnrollment$", "-test.v") // #nosec G204 -- only the copied test binary.
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	output, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(output), "--- SKIP:") {
		t.Fatal("unprivileged abandonment check failed")
	}
}
