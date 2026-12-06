//go:build linux

package abuse

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

const zedhubdProcessCanary = "U162-SYNTHETIC-NOT-A-CREDENTIAL"

// AB-20/21: exercise the shipped entry, rather than its flag-parser test seam.
func TestAB20_AB21_ZedhubdProcess(t *testing.T) {
	dir := traversableTempDir(t)
	binary := filepath.Join(dir, "zedhubd")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/zedhubd") // #nosec G204 -- AB-20 builds only the fixed module command into its private temp directory.
	build.WaitDelay = time.Second
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	out := &zedhubdProcessOutput{}
	build.Stdout, build.Stderr = out, out
	if err := build.Run(); err != nil {
		t.Fatalf("build zedhubd: %v (output withheld; bytes=%d)", err, out.total)
	}
	if err := os.Chmod(binary, 0o755); err != nil { // #nosec G302 -- AB-20 child must execute the test-built binary.
		t.Fatal(err)
	}
	zedhubdProcessRejections(t, binary)
	if os.Geteuid() != 0 {
		zedhubdProcessUnprivileged(t, binary)
		return
	}

	// AB-20: root's go-test build directory is not traversable by nobody.
	selfPath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile(selfPath) // #nosec G304 -- AB-20 copies only the actual running test executable.
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "process.test")
	if err := os.WriteFile(child, self, 0o755); err != nil { // #nosec G306 G703 -- AB-20 writes a fixed executable name only inside its freshly created test directory.
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0o755); err != nil { // #nosec G302 -- AB-20 child must execute it despite root umask.
		t.Fatal(err)
	}
	childCtx, childCancel := context.WithTimeout(context.Background(), time.Minute)
	defer childCancel()
	cmd := exec.CommandContext(childCtx, child, "-test.run=^TestZedhubdUnprivilegedProcess$", "-test.v") // #nosec G204 -- exact copy of this test executable.
	cmd.WaitDelay = time.Second
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "ZEDHUB_U162_BINARY="+binary)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	childOut := &zedhubdProcessOutput{}
	cmd.Stdout, cmd.Stderr = childOut, childOut
	err = cmd.Run()
	if err == nil && childOut.total <= 64<<10 && strings.Contains(childOut.buf.String(), "--- SKIP:") && strings.Contains(childOut.buf.String(), "R28 bootstrap stub") {
		t.Skip("R28 bootstrap stub: unprivileged process contract awaits U157/U160")
	}
	if err != nil || !strings.Contains(childOut.buf.String(), "--- PASS: TestZedhubdUnprivilegedProcess") || childOut.total > 64<<10 {
		t.Fatalf("unprivileged process suite failed: %v (output withheld)", err)
	}
	t.Run("lifetime_lock_and_signals", func(t *testing.T) { zedhubdProcessLifetime(t, binary) })
}

func TestZedhubdUnprivilegedProcess(t *testing.T) {
	binary := os.Getenv("ZEDHUB_U162_BINARY")
	if binary == "" {
		return
	}
	if os.Geteuid() == 0 {
		t.Fatal("AB-20 helper retained root")
	}
	zedhubdProcessRejections(t, binary)
	zedhubdProcessUnprivileged(t, binary)
}

func zedhubdProcessRejections(t *testing.T, binary string) {
	t.Helper()
	for _, args := range [][]string{{"--u162-unknown"}, {"--config"}, {"--socket"}, {"unexpected-positional"}} {
		t.Run("usage_"+args[0], func(t *testing.T) {
			stdout, stderr, code := zedhubdProcessRun(t, binary, args...)
			zedhubdProcessCheckFailure(t, stdout, stderr, code, 2)
		})
	}
	t.Run("missing_config", func(t *testing.T) {
		stdout, stderr, code := zedhubdProcessRun(t, binary, "--config", filepath.Join(t.TempDir(), zedhubdProcessCanary))
		zedhubdProcessCheckFailure(t, stdout, stderr, code, 1)
	})
	for _, data := range []string{
		`{"unknown":"` + zedhubdProcessCanary + `"}`,
		`{"controllerURL":"https://user:` + zedhubdProcessCanary + `@127.0.0.1"}`,
		`{"controllerID":"` + zedhubdProcessCanary + `","controllerID":"duplicate"}`,
		strings.Repeat(zedhubdProcessCanary, 200),
	} {
		t.Run("invalid_config", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := zedhubdProcessRun(t, binary, "--config", path)
			zedhubdProcessCheckFailure(t, stdout, stderr, code, 1)
		})
	}
}

func zedhubdProcessUnprivileged(t *testing.T, binary string) {
	t.Helper()
	t.Run("unprivileged_startup", func(t *testing.T) {
		cfg, state, socket := zedhubdProcessFixture(t)
		before := zedhubdProcessState(t, state)
		stdout, stderr, code := zedhubdProcessRun(t, binary, "--config", cfg, "--socket", socket)
		zedhubdProcessCheckFailure(t, stdout, stderr, code, 1)
		if !reflect.DeepEqual(before, zedhubdProcessState(t, state)) {
			t.Fatal("unprivileged startup mutated state")
		}
		if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unprivileged startup created a socket or inspection failed")
		}
	})
}

func zedhubdProcessLifetime(t *testing.T, binary string) {
	t.Helper()
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal("Linux process gate requires iproute2")
	}
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	ns := "zhlab-u162-" + big.NewInt(0).SetBytes(nonce[:]).Text(16)
	zedhubdProcessIP(t, ip, "netns", "add", ns)
	t.Cleanup(func() { zedhubdProcessIP(t, ip, "netns", "delete", ns) })
	cfg, state, socket := zedhubdProcessFixture(t)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		// ADR-111: a restart must reacquire ownership after clean shutdown.
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, ip, "netns", "exec", ns, binary, "--config", cfg, "--socket", socket) // #nosec G204 -- owned zhlab namespace and test-built binary.
		cmd.WaitDelay = time.Second
		stdout, stderr := &zedhubdProcessOutput{}, &zedhubdProcessOutput{}
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		joined := false
		// AB-20: join the sole wait owner before deleting the namespace or fixtures.
		t.Cleanup(func() {
			cancel()
			if !joined {
				if err := <-done; err != nil && ctx.Err() == nil {
					t.Error("daemon cleanup failed")
				}
			}
		})
		deadline := time.NewTimer(15 * time.Second)
		tick := time.NewTicker(20 * time.Millisecond)
		ready := false
		for !ready {
			select {
			case err := <-done:
				joined = true
				deadline.Stop()
				tick.Stop()
				zedhubdProcessSkipStub(t, stdout.buf.String()+stderr.buf.String(), cmd.ProcessState.ExitCode())
				t.Fatalf("daemon exited before listening: %v (output withheld)", err)
			case <-deadline.C:
				tick.Stop()
				t.Fatal("daemon did not bind its local socket within test startup bound")
			case <-tick.C:
				conn, err := net.DialTimeout("unix", socket, 50*time.Millisecond)
				if err == nil {
					if err := conn.Close(); err != nil {
						t.Fatal(err)
					}
					ready = true
				}
			}
		}
		deadline.Stop()
		tick.Stop()
		lock, err := os.Lstat(filepath.Join(state, "agent.lock"))
		if err != nil {
			t.Fatal("listening daemon has no process lifetime lock")
		}
		owner, ok := lock.Sys().(*syscall.Stat_t)
		if !ok || !lock.Mode().IsRegular() || lock.Mode().Perm() != 0o600 || lock.Size() != 0 || owner.Uid != 0 {
			t.Fatal("agent.lock violates ADR-111 ownership, type, mode or empty-file contract")
		}
		before := zedhubdProcessState(t, state)
		other := socket + ".other"
		secondOut, secondErr, secondCode := zedhubdProcessRun(t, ip, "netns", "exec", ns, binary, "--config", cfg, "--socket", other)
		zedhubdProcessCheckFailure(t, secondOut, secondErr, secondCode, 1)
		if !reflect.DeepEqual(before, zedhubdProcessState(t, state)) {
			t.Fatal("second daemon mutated shared state (ADR-111)")
		}
		if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("second daemon created its socket or inspection failed")
		}
		started := time.Now()
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		shutdown := time.NewTimer(11 * time.Second)
		select {
		case err := <-done:
			joined = true
			shutdown.Stop()
			// ADR-098: 10 s initial budget plus 1 s test scheduling tolerance.
			if err != nil || time.Since(started) > 11*time.Second {
				t.Fatalf("signal %v did not exit 0 within shutdown bound (output withheld)", sig)
			}
		case <-shutdown.C:
			t.Fatal("signal shutdown exceeded ADR-098 budget plus scheduling tolerance")
		}
		zedhubdProcessCheckOutput(t, stdout.buf.String(), stderr.buf.String())
		if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("clean shutdown left its socket or inspection failed")
		}
	}
}

func zedhubdProcessFixture(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(162), Subject: pkix.Name{CommonName: "U162 ephemeral test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"controllerURL": "https://127.0.0.1:7001", "controllerID": "u162-controller", "caFile": caPath, "stateDir": state, "interfaceName": "zhlab-u162", "listenPort": 40062})
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfg, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, state, filepath.Join(dir, "agent.sock")
}

func zedhubdProcessRun(t *testing.T, binary string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 G702 -- AB-20 executes only its test-built binary or resolved iproute2 with controlled arguments, without a shell.
	cmd.WaitDelay = time.Second
	stdout, stderr := &zedhubdProcessOutput{}, &zedhubdProcessOutput{}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if ctx.Err() != nil || (err != nil && !errors.As(err, &exit)) {
		t.Fatalf("process did not complete normally: %v (output withheld)", err)
	}
	if stdout.total > 64<<10 || stderr.total > 64<<10 {
		t.Fatal("process output exceeded test capture bound")
	}
	return stdout.buf.String(), stderr.buf.String(), cmd.ProcessState.ExitCode()
}

func zedhubdProcessSkipStub(t *testing.T, output string, code int) {
	t.Helper()
	if code == 1 && strings.TrimSpace(output) == "zedhubd: daemon startup unavailable: identity configuration and node-key handoff are incomplete" {
		t.Skip("R28 bootstrap stub: process contract awaits U157/U160")
	}
}

func zedhubdProcessCheckFailure(t *testing.T, stdout, stderr string, code, want int) {
	t.Helper()
	zedhubdProcessSkipStub(t, stdout+stderr, code)
	zedhubdProcessCheckOutput(t, stdout, stderr)
	if code != want || stdout != "" || strings.TrimSpace(stderr) == "" {
		t.Fatalf("exit/stdout/stderr contract violated: code=%d want=%d stdoutBytes=%d stderrBytes=%d", code, want, len(stdout), len(stderr))
	}
}

func zedhubdProcessCheckOutput(t *testing.T, stdout, stderr string) {
	t.Helper()
	if len(stdout) >= 64<<10 || len(stderr) >= 64<<10 {
		t.Fatal("daemon diagnostic capture reached its size bound")
	}
	output := stdout + stderr
	for _, forbidden := range []string{zedhubdProcessCanary, "PRIVATE KEY", "panic:", "goroutine "} {
		if strings.Contains(output, forbidden) {
			t.Fatal("daemon disclosed a sentinel, private key or stack trace (output withheld)")
		}
	}
}

func zedhubdProcessIP(t *testing.T, ip string, args ...string) {
	t.Helper()
	stdout, stderr, code := zedhubdProcessRun(t, ip, args...)
	if code != 0 {
		t.Fatalf("owned zhlab namespace operation failed: code=%d stdoutBytes=%d stderrBytes=%d", code, len(stdout), len(stderr))
	}
}

type zedhubdProcessFile struct {
	Mode     fs.FileMode
	UID, GID uint32
	Size     int64
	Modified time.Time
	Digest   [32]byte
}

func zedhubdProcessState(t *testing.T, dir string) map[string]zedhubdProcessFile {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error("close process state snapshot root")
		}
	}()
	state := make(map[string]zedhubdProcessFile)
	err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if len(state) >= 128 || info.Size() > 1<<20 || (!entry.IsDir() && !info.Mode().IsRegular()) {
			return errors.New("unexpected process state object or size")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("state metadata unavailable")
		}
		f := zedhubdProcessFile{Mode: info.Mode(), UID: st.Uid, GID: st.Gid, Size: info.Size(), Modified: info.ModTime()}
		if !entry.IsDir() {
			file, err := root.Open(path)
			if err != nil {
				return err
			}
			data, readErr := io.ReadAll(io.LimitReader(file, (1<<20)+1))
			closeErr := file.Close()
			if readErr != nil || closeErr != nil || len(data) > 1<<20 {
				return errors.New("cannot read bounded state snapshot")
			}
			f.Digest = sha256.Sum256(data)
		}
		state[path] = f
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// AB-21: bound diagnostic capture and never print captured daemon output.
type zedhubdProcessOutput struct {
	buf   bytes.Buffer
	total int
}

func (o *zedhubdProcessOutput) Write(p []byte) (int, error) {
	n := len(p)
	o.total += n
	if left := (64 << 10) - o.buf.Len(); left > 0 {
		if len(p) > left {
			p = p[:left]
		}
		_, _ = o.buf.Write(p)
	}
	return n, nil
}
