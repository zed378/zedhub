//go:build linux

package abuse

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// ADR-111/AB-20: SIGKILL must release kernel ownership even though neither
// teardown nor deferred Release runs. The process is always isolated from the
// shared host network; the unenrolled fixture never receives an up request.
func TestAB10_AB20_ZedhubdCrashRestart(t *testing.T) {
	dir := traversableTempDir(t)
	binary := filepath.Join(dir, "zedhubd")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/zedhubd") // #nosec G204 -- AB-20 builds the fixed repository command in a private directory.
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	cmd.WaitDelay = time.Second
	out := &zedhubdProcessOutput{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		t.Fatalf("build daemon: %v (output withheld; bytes=%d)", err, out.total)
	}
	if err := os.Chmod(binary, 0o755); err != nil { // #nosec G302 -- AB-20 unprivileged child executes this test-built binary.
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		zedhubdCrashUnprivileged(t, binary)
		return
	}

	// AB-20: copy the running test binary because root's Go build directory
	// cannot be traversed by the deliberately unprivileged child.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self) // #nosec G304 -- copies only this running test executable.
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "crash.test")
	if err := os.WriteFile(child, data, 0o755); err != nil { // #nosec G306 G703 -- fixed executable in this test's private directory.
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0o755); err != nil { // #nosec G302 -- AB-20 child needs execute permission regardless of umask.
		t.Fatal(err)
	}
	childCtx, childCancel := context.WithTimeout(ctx, time.Minute)
	defer childCancel()
	probe := exec.CommandContext(childCtx, child, "-test.run=^TestZedhubdCrashUnprivilegedChild$", "-test.v") // #nosec G204 -- exact copy of this test binary.
	probe.Dir = dir
	probe.Env = append(os.Environ(), "ZEDHUB_U173_BINARY="+binary)
	probe.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	probe.WaitDelay = time.Second
	childOut := &zedhubdProcessOutput{}
	probe.Stdout, probe.Stderr = childOut, childOut
	if err := probe.Run(); err != nil || childOut.total >= 64<<10 ||
		!strings.Contains(childOut.buf.String(), "--- PASS: TestZedhubdCrashUnprivilegedChild") || strings.Contains(childOut.buf.String(), "--- SKIP:") {
		t.Fatalf("unprivileged crash contract: %v (output withheld)", err)
	}

	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal("crash process test requires Linux iproute2")
	}
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	ns := "zhlab-u173-" + hex.EncodeToString(nonce[:])
	zedhubdProcessIP(t, ip, "netns", "add", ns)
	t.Cleanup(func() { zedhubdProcessIP(t, ip, "netns", "delete", ns) })
	cfg, state, socket := zedhubdProcessFixture(t)
	first := zedhubdCrashStart(t, ip, ns, binary, cfg, socket)
	zedhubdCrashStatus(t, socket)
	before := zedhubdProcessState(t, state)
	lockBefore, err := os.Lstat(filepath.Join(state, "agent.lock"))
	if err != nil || !lockBefore.Mode().IsRegular() || lockBefore.Mode().Perm() != 0o600 || lockBefore.Size() != 0 {
		t.Fatal("listening daemon did not create the ADR-111 lock")
	}
	otherSocket := socket + ".other"
	stdout, stderr, code := zedhubdProcessRun(t, ip, "netns", "exec", ns, binary, "--config", cfg, "--socket", otherSocket)
	zedhubdCrashRefused(t, stdout, stderr, code)
	if !reflect.DeepEqual(before, zedhubdProcessState(t, state)) {
		t.Fatal("competing daemon mutated the live owner's state")
	}
	if _, err := os.Lstat(otherSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("competing daemon created a socket")
	}
	first.stop(t, syscall.SIGKILL)
	if info, err := os.Lstat(socket); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatal("SIGKILL fixture did not leave the stale socket being tested")
	}
	second := zedhubdCrashStart(t, ip, ns, binary, cfg, socket)
	zedhubdCrashStatus(t, socket)
	lockAfter, err := os.Lstat(filepath.Join(state, "agent.lock"))
	if err != nil || !os.SameFile(lockBefore, lockAfter) {
		t.Fatal("restart replaced agent.lock instead of reacquiring the existing inode")
	}
	if !reflect.DeepEqual(before, zedhubdProcessState(t, state)) {
		t.Fatal("unenrolled restart changed protected state or node keys")
	}
	second.stop(t, syscall.SIGTERM)
	if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("restarted daemon failed to remove its own socket at shutdown")
	}
}

func TestZedhubdCrashUnprivilegedChild(t *testing.T) {
	if binary := os.Getenv("ZEDHUB_U173_BINARY"); binary != "" {
		if os.Geteuid() == 0 {
			t.Fatal("AB-20 helper retained root")
		}
		zedhubdCrashUnprivileged(t, binary)
	}
}

func zedhubdCrashUnprivileged(t *testing.T, binary string) {
	t.Helper()
	cfg, state, socket := zedhubdProcessFixture(t)
	before := zedhubdProcessState(t, state)
	for range 2 {
		stdout, stderr, code := zedhubdProcessRun(t, binary, "--config", cfg, "--socket", socket)
		zedhubdCrashRefused(t, stdout, stderr, code)
		if !reflect.DeepEqual(before, zedhubdProcessState(t, state)) {
			t.Fatal("unprivileged startup/restart mutated state")
		}
		if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unprivileged startup/restart created a socket")
		}
	}
}

func zedhubdCrashRefused(t *testing.T, stdout, stderr string, code int) {
	t.Helper()
	zedhubdProcessCheckOutput(t, stdout, stderr)
	if code != 1 || stdout != "" || strings.TrimSpace(stderr) == "" {
		t.Fatalf("startup refusal: exit=%d stdoutBytes=%d stderrBytes=%d", code, len(stdout), len(stderr))
	}
}

type zedhubdCrashProcess struct {
	cmd            *exec.Cmd
	cancel         context.CancelFunc
	done           chan error
	stdout, stderr *zedhubdProcessOutput
	joined         bool
}

func zedhubdCrashStart(t *testing.T, ip, ns, binary, cfg, socket string) *zedhubdCrashProcess {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	cmd := exec.CommandContext(ctx, ip, "netns", "exec", ns, binary, "--config", cfg, "--socket", socket) // #nosec G204 -- fixed test-built daemon in its owned zhlab namespace, without a shell.
	cmd.WaitDelay = time.Second
	p := &zedhubdCrashProcess{cmd: cmd, cancel: cancel, done: make(chan error, 1), stdout: &zedhubdProcessOutput{}, stderr: &zedhubdProcessOutput{}}
	cmd.Stdout, cmd.Stderr = p.stdout, p.stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() { p.done <- cmd.Wait() }()
	// AB-21: join Wait (and its output-copy workers) before reading buffers.
	t.Cleanup(func() {
		cancel()
		if !p.joined {
			if err := <-p.done; err != nil && ctx.Err() == nil {
				t.Error("crash daemon cleanup failed")
			}
			p.joined = true
		}
		zedhubdProcessCheckOutput(t, p.stdout.buf.String(), p.stderr.buf.String())
	})
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-p.done:
			p.joined = true
			t.Fatalf("daemon exited before readiness: %v (output withheld)", err)
		case <-timer.C:
			t.Fatal("daemon startup exceeded test bound")
		case <-tick.C:
			conn, err := net.DialTimeout("unix", socket, 50*time.Millisecond)
			if err == nil {
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				return p
			}
		}
	}
}

func (p *zedhubdCrashProcess) stop(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := p.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(11 * time.Second)
	defer timer.Stop()
	select {
	case err := <-p.done:
		p.joined = true
		if sig == syscall.SIGKILL {
			ws, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus)
			if err == nil || !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatal("first daemon was not terminated by SIGKILL")
			}
		} else if err != nil {
			t.Fatalf("restarted daemon did not shut down cleanly: %v", err)
		}
	case <-timer.C:
		t.Fatal("daemon termination exceeded test bound")
	}
}

func zedhubdCrashStatus(t *testing.T, socket string) {
	t.Helper()
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := localapi.WriteFrame(conn, []byte(`{"version":1,"method":"status","payload":{}}`), localapi.MaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	frame, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes)
	if err != nil {
		t.Fatal(err)
	}
	var response localapi.Response
	if err := json.Unmarshal(frame, &response); err != nil || !response.OK || response.Error != nil || response.Version != 1 {
		t.Fatal("daemon status failed (payload withheld)")
	}
	var status localapi.StatusResult
	if err := json.Unmarshal(response.Payload, &status); err != nil {
		t.Fatal("invalid daemon status payload")
	}
	if status.GateOpen || status.ControllerConnected || status.NodeID != "" || status.NetworkID != "" || len(status.Peers) != 0 || status.LeaseExpires != 0 {
		t.Fatal("unenrolled daemon acquired overlay authority before or after crash")
	}
}

// ADR-057/089: reconstruct the real installer over the prior committed record.
// Only host operations are fake; recovery must close stale admission before
// touching the device, preserve the floor and await a fresh snapshot. This
// component test also runs without root and never creates network objects.
func TestAB10_AB13_ZedhubdCrashInstallerRecovery(t *testing.T) {
	clock := newABRuntimeClock(1000)
	store := &abRuntimeStore{}
	first := newABRuntimeInstaller(t, &abRuntimeFilter{}, &abRuntimeDataplane{}, store, clock)
	if err := first.Start(context.Background(), abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	receiver := newABRuntimeReceiver(t, first, clock)
	if err := receiver.HandleNetmap(context.Background(), abRuntimeSnapshot(1, 1, 7, 1000, 87400, 173800)); err != nil {
		t.Fatal(err)
	}
	if !first.Status().GateOpen {
		t.Fatal("pre-crash authenticated snapshot never opened the gate")
	}
	// AB-13: deliberately omit Down, just as a SIGKILL omits teardown.
	events := []string{}
	f := &zedhubdCrashFilter{abRuntimeFilter: abRuntimeFilter{open: true}, events: &events}
	d := &zedhubdCrashDataplane{events: &events, filter: f}
	restarted := newABRuntimeInstaller(t, f, d, store, clock)
	if err := restarted.Start(context.Background(), abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, []string{"close_owned_table", "recover_owned_device"}) {
		t.Fatalf("restart recovery order = %v", events)
	}
	status := restarted.Status()
	if f.isOpen() || status.GateOpen || status.HasActiveSessionSnapshot || status.RevisionFloor != 7 {
		t.Fatal("restart restored authorization from disk or lost protected revision floor")
	}
	recv := newABRuntimeReceiver(t, restarted, clock)
	if err := recv.SeedRevisionFloor(status.RevisionFloor); err != nil {
		t.Fatal(err)
	}
	if err := recv.HandleNetmap(context.Background(), abRuntimeSnapshot(2, 1, 6, 1000, 87400, 173800)); err == nil {
		t.Fatal("restart accepted a snapshot below its protected revision floor")
	}
	if f.isOpen() || restarted.Status().GateOpen {
		t.Fatal("rejected restart snapshot opened the gate")
	}
	if err := recv.HandleNetmap(context.Background(), abRuntimeSnapshot(2, 1, 7, 1000, 87400, 173800)); err != nil {
		t.Fatal(err)
	}
	if !f.isOpen() || !restarted.Status().GateOpen {
		t.Fatal("fresh authenticated snapshot did not restore admission")
	}
	if err := restarted.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
}

type zedhubdCrashFilter struct {
	abRuntimeFilter
	events *[]string
}

func (f *zedhubdCrashFilter) EnsureClosedTable(ctx context.Context, allow bool) error {
	if !allow {
		return errors.New("restart did not authorize recovery from protected ownership")
	}
	*f.events = append(*f.events, "close_owned_table")
	return f.abRuntimeFilter.EnsureClosedTable(ctx, allow)
}

type zedhubdCrashDataplane struct {
	abRuntimeDataplane
	events *[]string
	filter *zedhubdCrashFilter
}

func (d *zedhubdCrashDataplane) EnsureDevice(_ context.Context, allow bool) error {
	if !allow {
		return errors.New("restart did not authorize recovery of its owned device")
	}
	if d.filter.isOpen() {
		return errors.New("stale device recovered before admission was closed")
	}
	*d.events = append(*d.events, "recover_owned_device")
	return nil
}
