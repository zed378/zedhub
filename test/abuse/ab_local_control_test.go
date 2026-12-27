//go:build linux

package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/cli"
)

// localControlRuntime isolates networking while exercising the real handler,
// framed socket, credential checks, client and CLI rendering (P1-11, P1-12).
type localControlRuntime struct {
	mu                                           sync.Mutex
	state                                        string
	upErr, downErr, statusErr, peerErr, probeErr error
	grant                                        bool
	upCalls, downCalls, probeCalls               int
	credentialOK                                 bool
	family                                       ping.Family
	address                                      netip.Addr
}

type localControlFailure string

func (e localControlFailure) Error() string          { return "SYNTHETIC_CREDENTIAL" }
func (e localControlFailure) LocalErrorCode() string { return string(e) }

func (r *localControlRuntime) Up(_ context.Context, url, network, key string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.upCalls++
	// AB-21: retain only whether synthetic input reached the seam, never the key.
	r.credentialOK = url == "https://controller.example" && network == "11111111-1111-4111-8111-111111111111" && key == "zhpa_"+strings.Repeat("A", 43)
	if r.upErr != nil {
		return r.upErr
	}
	r.state = "connected"
	return nil
}

func (r *localControlRuntime) Down(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.downCalls++
	if r.downErr != nil {
		return r.downErr
	}
	r.state = "down"
	return nil
}

func (r *localControlRuntime) Status(context.Context) (lifecycle.Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := lifecycle.Status{State: r.state, NodeID: "node-local", NetworkID: "network-local", Addresses: []string{}, Peers: []lifecycle.StatusPeer{}}
	if r.state == "connected" {
		s.ControllerConnected, s.GateOpen = true, true
		s.Addresses = []string{"100.64.0.1/32", "fd00::1/128"}
		s.LeaseExpires = 1796385600 // Synthetic ADR-099 metadata, not a clock input.
		s.Peers = []lifecycle.StatusPeer{{NodeID: "peer", Addresses: []string{"100.64.0.2", "fd00::2"}, LastHandshake: 0, Path: localapi.PathRelay}}
	}
	return s, r.statusErr
}

func (r *localControlRuntime) ResolvePeer(_ context.Context, selector string) (lifecycle.Peer, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	peer := lifecycle.Peer{NodeID: "peer", Active: true, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")}}
	if r.grant {
		peer.EchoAddresses = peer.Addresses
	}
	return peer, selector == "peer", r.peerErr
}

func (r *localControlRuntime) Probe(_ context.Context, addr netip.Addr, family ping.Family, count uint32, _ time.Duration) ([]ping.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probeCalls++
	r.address, r.family = addr, family
	if r.probeErr != nil {
		return nil, r.probeErr
	}
	results := make([]ping.Result, count)
	for i := range results {
		results[i] = ping.Result{Status: ping.StatusOK, RTT: time.Millisecond}
	}
	return results, nil
}

func localControlSocket(t *testing.T, runtime *localControlRuntime) (string, func()) {
	t.Helper()
	handler, err := lifecycle.New(lifecycle.Dependencies{Runtime: runtime, Status: runtime, Peers: runtime, Pinger: runtime})
	if err != nil {
		t.Fatal(err)
	}
	// P1-11: keep AF_UNIX paths below Linux's limit even for long subtest names.
	dir, err := os.MkdirTemp("", "zhlab-local-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove owned socket directory: %v", err)
		}
	})
	path := filepath.Join(dir, "zedhub", "agent.sock")
	var logs bytes.Buffer
	server, err := localapi.NewServer(localapi.Config{Path: path, Logger: slog.New(slog.NewTextHandler(&logs, nil))}, handler)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			defer cancel()
			shutdown, release := context.WithTimeout(context.Background(), 10*time.Second)
			defer release()
			if err := server.Shutdown(shutdown); err != nil {
				t.Errorf("socket shutdown: %v", err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("socket serve: %v", err)
				}
				// AB-21: Serve has joined all handlers before reading the log buffer.
				if strings.Contains(logs.String(), "zhpa_") || strings.Contains(logs.String(), "SYNTHETIC_CREDENTIAL") {
					t.Error("socket logs disclosed synthetic credentials")
				}
			case <-shutdown.Done():
				t.Error("socket worker did not stop within ADR-098 deadline")
			}
		})
	}
	t.Cleanup(stop)
	return path, stop
}

func localControlCLI(t *testing.T, socket string, want int, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	runner := cli.Runner{Stdin: strings.NewReader("zhpa_" + strings.Repeat("A", 43) + "\n"), Stdout: &out, Stderr: &stderr}
	args = append([]string{"--socket", socket, "--timeout", "10s"}, args...)
	code := runner.Run(context.Background(), args)
	if strings.Contains(out.String()+stderr.String(), "zhpa_") || strings.Contains(out.String()+stderr.String(), "SYNTHETIC_CREDENTIAL") {
		t.Fatal("CLI disclosed synthetic credentials")
	}
	if code != want {
		t.Fatalf("CLI exit=%d want=%d stderr=%s", code, want, &stderr)
	}
	if want == 0 && stderr.Len() != 0 {
		t.Fatalf("successful CLI wrote stderr: %s", &stderr)
	}
	if want != 0 && out.Len() != 0 {
		t.Fatal("failed operation returned success data")
	}
	return out.String()
}

func TestAB20_AB21_LocalControlLifecycleCLI(t *testing.T) {
	if localControlUnprivileged(t) {
		return
	}
	runtime := &localControlRuntime{state: "down", grant: true}
	socket, stop := localControlSocket(t, runtime)
	for range 2 {
		localControlCLI(t, socket, 0, "up", "--controller", "https://controller.example", "--network", "11111111-1111-4111-8111-111111111111", "--preauth-key-stdin")
	}
	statusJSON := localControlCLI(t, socket, 0, "status", "--json")
	var status localapi.StatusResult
	if err := json.Unmarshal([]byte(statusJSON), &status); err != nil {
		t.Fatal(err)
	}
	if status.State != "connected" || !status.ControllerConnected || !status.GateOpen || status.NodeID != "node-local" || status.NetworkID != "network-local" || len(status.Addresses) != 2 || len(status.Peers) != 1 || status.Peers[0].NodeID != "peer" || status.Peers[0].LastHandshake != 0 || status.LeaseExpires != 1796385600 {
		t.Fatal("status lost ADR-099 state")
	}
	for _, family := range []string{"--ipv4", "--ipv6"} {
		data := localControlCLI(t, socket, 0, "ping", "peer", family, "--count", "2", "--probe-timeout", "100ms", "--json")
		var result localapi.PingResult
		if err := json.Unmarshal([]byte(data), &result); err != nil {
			t.Fatal(err)
		}
		if result.Transmitted != 2 || result.Received != 2 || result.RTTMinMS != 1 || result.RTTAvgMS != 1 || result.RTTMaxMS != 1 {
			t.Fatal("ping lost ADR-099 summary")
		}
		runtime.mu.Lock()
		matches := runtime.family == ping.IPv4 && runtime.address.Is4()
		if family == "--ipv6" {
			matches = runtime.family == ping.IPv6 && runtime.address.Is6()
		}
		runtime.mu.Unlock()
		if !matches {
			t.Fatal("ping selected wrong address family")
		}
	}
	localControlCLI(t, socket, 6, "ping", "unknown")
	runtime.mu.Lock()
	runtime.grant = false
	runtime.mu.Unlock()
	localControlCLI(t, socket, 6, "ping", "peer")
	for range 2 {
		localControlCLI(t, socket, 0, "down")
	}
	localControlCLI(t, socket, 1, "ping", "peer")
	data := localControlCLI(t, socket, 0, "status", "--json")
	if err := json.Unmarshal([]byte(data), &status); err != nil {
		t.Fatal(err)
	}
	if status.State != "down" || status.GateOpen || status.ControllerConnected || len(status.Peers) != 0 {
		t.Fatal("down retained active view")
	}
	runtime.mu.Lock()
	valid := runtime.upCalls == 2 && runtime.downCalls == 2 && runtime.probeCalls == 2 && runtime.credentialOK
	runtime.mu.Unlock()
	if !valid {
		t.Fatal("wrong lifecycle delegation or denied ping reached probe")
	}
	stop()
	localControlCLI(t, socket, 4, "status")
}

func TestAB21_LocalControlDependencyErrorsStaySecretFree(t *testing.T) {
	if localControlUnprivileged(t) {
		return
	}
	for _, operation := range []string{"up", "down", "status", "peer", "probe"} {
		t.Run(operation, func(t *testing.T) {
			runtime := &localControlRuntime{state: "connected", grant: true}
			secretErr := errors.New("SYNTHETIC_CREDENTIAL_" + operation)
			args := []string{operation}
			switch operation {
			case "up":
				runtime.upErr = secretErr
				args = append(args, "--preauth-key-stdin")
			case "down":
				runtime.downErr = secretErr
			case "status":
				runtime.statusErr = secretErr
			case "peer":
				runtime.peerErr = secretErr
				args = []string{"ping", "peer"}
			case "probe":
				runtime.probeErr = secretErr
				args = []string{"ping", "peer"}
			}
			socket, _ := localControlSocket(t, runtime)
			localControlCLI(t, socket, 1, args...)
		})
	}
}

func TestAB21_LocalControlEnrollmentAndTimeoutExitCodes(t *testing.T) {
	if localControlUnprivileged(t) {
		return
	}
	for _, tc := range []struct {
		name string
		err  error
		exit int
	}{
		{"not-enrolled", localControlFailure("NOT_ENROLLED"), 5},
		{"enrollment-rejected", localControlFailure("ENROLLMENT_FAILED"), 5},
		{"controller-unreachable", localControlFailure("CONTROLLER_UNREACHABLE"), 4},
		{"not-connected", agentruntime.ErrNotConnected, 4},
		{"deadline", context.DeadlineExceeded, 7},
		{"canceled", context.Canceled, 7},
		{"unknown-code", localControlFailure("SYNTHETIC_CREDENTIAL"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime := &localControlRuntime{state: "down", upErr: tc.err}
			socket, _ := localControlSocket(t, runtime)
			localControlCLI(t, socket, tc.exit, "up", "--preauth-key-stdin")
			data := localControlCLI(t, socket, 0, "status", "--json")
			var status localapi.StatusResult
			if err := json.Unmarshal([]byte(data), &status); err != nil {
				t.Fatal(err)
			}
			if status.State != "down" || status.GateOpen {
				t.Fatal("failed up activated overlay")
			}
		})
	}
}

// AB-20: ordinary users exercise refusal instead of skipping the abuse gate.
func localControlUnprivileged(t *testing.T) bool {
	t.Helper()
	if os.Geteuid() == 0 {
		return false
	}
	h, err := lifecycle.New(lifecycle.Dependencies{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := localapi.NewServer(localapi.Config{Path: filepath.Join(t.TempDir(), "zedhub", "agent.sock")}, h)
	if err == nil {
		defer func() { _ = s.Close() }()
		if err := s.Listen(); err == nil {
			t.Fatal("unprivileged process opened the privileged socket")
		}
	}
	return true
}

func TestAB20_AB21_LocalControlUnprivilegedChild(t *testing.T) {
	if os.Geteuid() != 0 {
		return
	}
	dir := traversableTempDir(t)
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "local-control.test")
	if err := os.WriteFile(child, binary, 0o755); err != nil { // #nosec G306 -- AB-20 child must execute the test binary.
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, child, "-test.run=^(TestAB21_BootstrapFailedEnrollmentErasesCredentialBuffer|TestAB20_AB21_LocalControlLifecycleCLI|TestAB21_LocalControlDependencyErrorsStaySecretFree|TestAB21_LocalControlEnrollmentAndTimeoutExitCodes)$", "-test.v") // #nosec G204 -- AB-20 executes only this test binary.
	command.Dir = dir
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	output, err := command.CombinedOutput()
	if err != nil || strings.Contains(string(output), "--- SKIP:") || !strings.Contains(string(output), "--- PASS: TestAB21_BootstrapFailedEnrollmentErasesCredentialBuffer") {
		t.Fatal("unprivileged lifecycle and erasure checks did not pass")
	}
}
