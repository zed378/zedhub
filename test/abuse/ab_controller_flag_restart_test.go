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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/cli"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ADR-113: losing the pending/completed address, redirecting a retry, or
// re-enrolling a completed node must fail these real socket/file-store checks.
func TestAB01_AB21_ControllerFlagSocketRestart(t *testing.T) {
	if os.Geteuid() != 0 {
		u205Unprivileged(t)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := filepath.Join(traversableTempDir(t), "state")
	local, err := keys.Generate()
	if err != nil {
		t.Fatal("generate local identity")
	}
	cfg, err := config.Parse([]byte(`{"controllerID":"controller-one","caFile":"/etc/zedhub/ca.pem"}`))
	if err != nil || cfg.ControllerURL != "" {
		t.Fatal("configuration without controllerURL rejected")
	}
	secret := string(validEnrollFlowKey(t))
	var attempts atomic.Int32
	var op []byte // Only used by serialized enrollment callbacks; checked after server shutdown.
	enroll := func(callCtx context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		attempt := attempts.Add(1)
		s, openErr := identity.OpenFileStore(dir)
		if openErr != nil {
			return nil, openErr
		}
		pending, loadErr := s.LoadPending(callCtx, cfg.ControllerID, enrollFlowNetwork)
		if loadErr != nil || pending.ControllerURL != "https://controller.example:443" ||
			c.ControllerURL != pending.ControllerURL || c.PreAuthKey.WireValue() != secret ||
			!bytes.Equal(c.ClientOpID, pending.ClientOpID) {
			return nil, errors.New("durable destination or credential binding lost")
		}
		if attempt == 1 {
			op = append([]byte(nil), pending.ClientOpID...)
			return nil, errors.New("synthetic enrollment interruption")
		}
		if !bytes.Equal(op, pending.ClientOpID) {
			return nil, errors.New("retry operation changed")
		}
		return enrollFlowReply(enrollFlowNetwork), nil
	}
	start := func() (string, func()) {
		return u205Socket(t, ctx, dir, cfg.ControllerURL, local, enroll)
	}
	socket, stop := start()
	u205Up(t, ctx, socket, "controller.example", secret, 5)
	stop()
	s, err := identity.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.LoadPending(ctx, cfg.ControllerID, enrollFlowNetwork)
	if err != nil || pending.ControllerURL != "https://controller.example:443" || len(op) == 0 {
		t.Fatal("interrupted enrollment did not preserve canonical origin")
	}
	u205File(t, dir, identity.PendingFileName, secret)
	socket, stop = start()
	u205Up(t, ctx, socket, "other.example", secret, 2)
	if attempts.Load() != 1 {
		t.Fatal("conflicting pending address transmitted credentials")
	}
	// ADR-110: this fixture has no overlay. Enrollment completes durably, but
	// the real CLI must continue to report not connected (exit 4).
	u205Up(t, ctx, socket, "", secret, 4)
	stop()
	s, err = identity.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.Load(ctx, cfg.ControllerID)
	if err != nil || rec.ControllerURL != "https://controller.example:443" || !bytes.Equal(rec.ClientOpID, op) {
		t.Fatal("completed identity lost durable origin or retry operation")
	}
	if _, err := s.LoadPending(ctx, cfg.ControllerID, enrollFlowNetwork); !errors.Is(err, identity.ErrMissing) {
		t.Fatal("completed enrollment retained pending state")
	}
	u205File(t, dir, identity.FileName, secret)
	socket, stop = start()
	u205Up(t, ctx, socket, "", "", 4)
	u205Up(t, ctx, socket, "https://controller.example/", "", 4)
	u205Up(t, ctx, socket, "other.example", secret, 2)
	u205DeniedChild(t, ctx, socket)
	stop()
	if attempts.Load() != 2 {
		t.Fatal("enrolled restart or mismatch re-enrolled the node")
	}
	protected, err := state.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub := local.PublicKeys()
	_, exists, err := protected.Load(state.ExpectedBinding{
		NetworkID: enrollFlowNetwork, RecipientNodeID: enrollFlowNode,
		MachinePublicKey: pub.Machine, NodePublicKey: pub.Node,
		ControllerOrigin: "https://controller.example:443",
	}, true)
	if err != nil || !exists {
		t.Fatal("protected installation record lost bound origin")
	}
}

// ADR-113/U177: a flag cannot upgrade an address-less legacy record. A
// configured origin is still required; authenticated migration is undecided.
func TestAB01_ControllerFlagSocketLegacyV1(t *testing.T) {
	if os.Geteuid() != 0 {
		u205Unprivileged(t)
		return
	}
	for _, completed := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending", true: "completed"}[completed], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			dir := filepath.Join(traversableTempDir(t), "state")
			s, err := identity.OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			p := identity.Pending{Version: 1, ControllerID: enrollFlowControllerID, NetworkID: enrollFlowNetwork, ClientOpID: []byte("0123456789abcdef")}
			if err := s.SavePending(ctx, p); err != nil {
				t.Fatal(err)
			}
			if completed {
				r := identity.Record{Version: 1, ControllerID: p.ControllerID, NetworkID: p.NetworkID, NodeID: enrollFlowNode, ClientOpID: p.ClientOpID}
				if err := s.Save(ctx, r); err != nil {
					t.Fatal(err)
				}
				if err := s.RemovePending(ctx, p); err != nil {
					t.Fatal(err)
				}
			}
			local, err := keys.Generate()
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			enroll := func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
				calls.Add(1)
				if c.ControllerURL != "https://controller.example:443" {
					return nil, errors.New("legacy destination changed")
				}
				return enrollFlowReply(enrollFlowNetwork), nil
			}
			secret := string(validEnrollFlowKey(t))
			socket, stop := u205Socket(t, ctx, dir, "", local, enroll)
			u205Up(t, ctx, socket, "controller.example", secret, 1)
			stop()
			if calls.Load() != 0 {
				t.Fatal("flag backfilled legacy binding")
			}
			socket, stop = u205Socket(t, ctx, dir, "https://controller.example", local, enroll)
			u205Up(t, ctx, socket, "other.example", secret, 2)
			u205Up(t, ctx, socket, "", secret, 4)
			stop()
			rec, err := s.Load(ctx, enrollFlowControllerID)
			if err != nil || rec.ControllerURL != "" {
				t.Fatal("legacy record silently migrated")
			}
			want := int32(1)
			if completed {
				want = 0
			}
			if calls.Load() != want {
				t.Fatal("unexpected legacy enrollment count")
			}
		})
	}
}

// u205Runtime bridges the actual lifecycle handler to enrollment preparation;
// it deliberately provides no overlay/readiness or automatic reconnect evidence.
type u205Runtime struct{ p *enrollflow.Preparer }

func (r u205Runtime) Up(ctx context.Context, address, network, key string) error {
	if err := r.p.PrepareUp(ctx, address, network, []byte(key)); err != nil {
		return err
	}
	// ADR-110: preparation alone cannot establish gate readiness.
	return agentruntime.ErrNotConnected
}
func (u205Runtime) Down(context.Context) error { return nil }

func u205Socket(t *testing.T, ctx context.Context, dir, configured string, local *keys.Identity, enroll enrollflow.EnrollFunc) (string, func()) {
	t.Helper()
	s, err := identity.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := state.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := enrollflow.New(enrollflow.Config{ControllerURL: configured, ControllerID: enrollFlowControllerID,
		RootCAs: x509.NewCertPool(), Identity: local, IdentityStore: s, ProtectedRecord: protected, Enroll: enroll})
	if err != nil {
		t.Fatal(err)
	}
	h, err := lifecycle.New(lifecycle.Dependencies{Runtime: u205Runtime{p}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(dir), "socket", "agent.sock")
	server, err := localapi.NewServer(localapi.Config{Path: path, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Listen(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	var stopped atomic.Bool
	stop := func() {
		if stopped.Swap(true) {
			return
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			t.Fatal("socket shutdown failed", err)
		}
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Error("socket serve failed", err)
			}
		case <-shutdown.Done():
			t.Fatal("socket serve did not terminate")
		}
	}
	t.Cleanup(stop)
	return path, stop
}

func u205Up(t *testing.T, ctx context.Context, socket, address, secret string, want int) {
	t.Helper()
	var out, errout bytes.Buffer
	args := []string{"up", "--socket", socket, "--network", enrollFlowNetwork}
	if address != "" {
		args = append(args, "--controller", address)
	}
	if secret != "" {
		args = append(args, "--preauth-key-stdin")
	}
	r := cli.Runner{Stdin: bytes.NewBufferString(secret + "\n"), Stdout: &out, Stderr: &errout}
	got := r.Run(ctx, args)
	if secret != "" && (bytes.Contains(out.Bytes(), []byte(secret)) || bytes.Contains(errout.Bytes(), []byte(secret))) {
		t.Fatal("credential leaked through CLI output")
	}
	if got != want {
		t.Fatalf("up exit=%d want=%d (output withheld)", got, want)
	}
}

func u205File(t *testing.T, dir, name, secret string) {
	t.Helper()
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path)
	if err != nil || bytes.Contains(b, []byte(secret)) {
		t.Fatal("durable file missing or contains credential")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("durable file permissions are not 0600")
	}
}

func u205Unprivileged(t *testing.T) {
	t.Helper()
	if _, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "state")); !errors.Is(err, identity.ErrStorage) {
		t.Fatal("ordinary user obtained privileged identity persistence")
	}
	if socket := os.Getenv("ZEDHUB_U205_SOCKET"); socket != "" {
		u205Up(t, context.Background(), socket, "controller.example", "", 3)
	}
}

func u205DeniedChild(t *testing.T, ctx context.Context, socket string) {
	t.Helper()
	dir := traversableTempDir(t)
	b, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "u205.test")
	if err := os.WriteFile(path, b, 0o755); err != nil { // #nosec G306 -- AB-20 copied test executable for nobody.
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil { // #nosec G302 -- AB-20 child must execute copied binary.
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, path, "-test.run=^TestAB01_AB21_ControllerFlagSocketRestart$") // #nosec G204 -- fixed test selector and temporary copied binary.
	child.Dir = dir
	child.Env = append(os.Environ(), "ZEDHUB_U205_SOCKET="+socket)
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{65534}}}
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged boundary child: %v\n%s", err, output)
	}
}
