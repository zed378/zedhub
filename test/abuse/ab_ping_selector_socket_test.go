//go:build linux

package abuse

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/cli"
)

const socketSelectorPeer = "33333333-3333-4333-8333-333333333333"

type socketSelectorRuntime struct{}

// AB-13: a cached diagnostic view cannot override an expired authority scope.
// An already-expired scope keeps the test independent of scheduler timing.
type socketSelectorExpired struct {
	view  adapters.InstalledView
	scope context.Context
}

func (s socketSelectorExpired) Installed() (adapters.InstalledView, context.Context) {
	return s.view, s.scope
}

func (socketSelectorRuntime) Snapshot() agentruntime.RuntimeStatus {
	return agentruntime.RuntimeStatus{Running: true, ControllerConnected: true}
}

// Only the packet sender is replaced: the real installed-generation authority
// must approve every target before this fake records a transmission (AB-12/13).
type socketSelectorProbe struct {
	calls   atomic.Int32
	auth    *adapters.Adapter
	mu      sync.Mutex
	targets []netip.Addr
}

func (p *socketSelectorProbe) Probe(ctx context.Context, target netip.Addr, family ping.Family, count uint32, _ time.Duration) ([]ping.Result, error) {
	p.calls.Add(1)
	scope, err := p.auth.ProbeContext(ctx, target)
	if err != nil {
		return nil, err
	}
	if err := scope.Err(); err != nil {
		return nil, err
	}
	if target.Is4() != (family == ping.IPv4) {
		return nil, ping.ErrInvalidOptions
	}
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
	results := make([]ping.Result, count)
	for i := range results {
		results[i] = ping.Result{Status: ping.StatusOK, RTT: time.Millisecond}
	}
	return results, nil
}

func (p *socketSelectorProbe) recorded() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]netip.Addr(nil), p.targets...)
}

type socketSelectorCase struct {
	Name     string
	Selector string
	Family   string
	Code     int
	Target   string
}

func socketSelectorCases() []socketSelectorCase {
	return []socketSelectorCase{
		{"node-v4", socketSelectorPeer, "--ipv4", 0, "100.64.0.2"},
		{"node-v6", socketSelectorPeer, "--ipv6", 0, "fd00::2"},
		{"address-v4", "100.64.0.2", "--ipv4", 0, "100.64.0.2"},
		{"address-v6", "fd00::2", "--ipv6", 0, "fd00::2"},
		{"family-mismatch", "fd00::2", "--ipv4", 6, ""},
		{"name", "SYNTHETIC_SECRET_PEER", "--ipv4", 6, ""},
		{"hostname", "SYNTHETIC_SECRET.example", "--ipv4", 6, ""},
		{"outside-v4", "100.64.0.99", "--ipv4", 6, ""},
		{"outside-v6", "fd00::99", "--ipv6", 6, ""},
		{"unknown-id", "44444444-4444-4444-8444-444444444444", "--ipv4", 6, ""},
		{"malformed-id", "33333333-3333-4333-8333-33333333333z", "--ipv4", 6, ""},
		{"oversize", strings.Repeat("x", 257), "--ipv4", 2, ""},
	}
}

func runSocketSelectorCLI(t *testing.T, path string, cases []socketSelectorCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var out, errout bytes.Buffer
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			code := (cli.Runner{Stdout: &out, Stderr: &errout}).Run(ctx, []string{"ping", tc.Selector, tc.Family, "--socket", path, "--count", "1", "--probe-timeout", "100ms"})
			if code != tc.Code {
				t.Fatalf("exit=%d want=%d stderr=%s", code, tc.Code, &errout)
			}
			if tc.Code == 0 {
				if !strings.Contains(out.String(), "1 probes transmitted, 1 replies matched") || errout.Len() != 0 {
					t.Fatal("missing reply or unexpected stderr")
				}
			} else if out.Len() != 0 || errout.Len() == 0 || errout.Len() > 512 || strings.Contains(errout.String(), tc.Selector) || strings.Contains(errout.String(), "SYNTHETIC_SECRET") {
				t.Fatal("refusal is not bounded and sanitized")
			}
		})
	}
}

func TestAB12_AB13_AB21_PingSelectorSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		// ADR-073 requires a privileged daemon; an ordinary test invocation must
		// prove refusal, rather than skip or weaken the production server checks.
		s, err := localapi.NewServer(localapi.Config{Path: filepath.Join(t.TempDir(), "agent.sock")}, localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
			t.Error("unprivileged daemon dispatched a request")
			return localapi.Response{}, nil
		}))
		if err == nil {
			defer func() { _ = s.Close() }()
			if err := s.Listen(); err == nil {
				t.Fatal("ordinary user started privileged local API")
			}
		}
		return
	}
	group, err := user.LookupGroupId("65534")
	if err != nil {
		t.Fatal(err)
	}
	// AB-20: the copied test binary is traversable by the authorized operator;
	// socket admission still uses production DAC and peer-credential checks.
	dir := traversableTempDir(t)
	child := filepath.Join(dir, "selector.test")
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(child, binary, 0o755); err != nil { // #nosec G306 -- executable for the unprivileged AB-20 child
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0o755); err != nil { // #nosec G302 -- override a restrictive root umask for the copied AB-20 test binary
		t.Fatal(err)
	}
	for _, mode := range []string{"granted", "reciprocal-only", "expired"} {
		t.Run(mode, func(t *testing.T) {
			views, err := adapters.NewViews(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer views.Detach()
			deadline := time.Now().Add(time.Minute)
			lease := deadline.Unix()
			view := adapters.InstalledView{
				Deadline:     deadline,
				Installation: install.Status{Started: true, GateOpen: true, HasActiveSessionSnapshot: true, ActiveEpoch: 1, ActiveSeq: 1, ActivePolicyRevision: 1, LeaseExpiresUnixS: lease, OwnAddresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00::1/128")}},
				Netmap:       netmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseExpiresUnixS: lease},
				Peers:        []netmap.AuthorizedPeer{{NodeID: socketSelectorPeer, NodePublicKey: [32]byte{7}, Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")}, MayInitiateEcho: mode != "reciprocal-only", LeaseExpiresUnixS: lease}},
			}
			if mode != "reciprocal-only" {
				view.Peers[0].EchoAddresses = view.Peers[0].Addresses
			}
			if err := views.Publish(view); err != nil {
				t.Fatal(err)
			}
			var installed adapters.InstalledSource = views
			if mode == "expired" {
				view.Deadline = time.Now().Add(-time.Second)
				view.Installation.LeaseExpiresUnixS = view.Deadline.Unix()
				view.Netmap.LeaseExpiresUnixS = view.Deadline.Unix()
				view.Peers[0].LeaseExpiresUnixS = view.Deadline.Unix()
				scope, cancel := context.WithDeadline(t.Context(), view.Deadline)
				defer cancel()
				installed = socketSelectorExpired{view: view, scope: scope}
			}
			a, err := adapters.New(adapters.Config{NodeID: "11111111-1111-4111-8111-111111111111", NetworkID: "22222222-2222-4222-8222-222222222222", Runtime: socketSelectorRuntime{}, Installed: installed})
			if err != nil {
				t.Fatal(err)
			}
			probe := &socketSelectorProbe{auth: a}
			h, err := lifecycle.New(lifecycle.Dependencies{Status: a, Peers: a, Pinger: probe})
			if err != nil {
				t.Fatal(err)
			}
			_, path, _ := startLocalSocketServer(t, localapi.Config{OperatorGroup: group.Name}, h)
			cases := socketSelectorCases()
			if mode != "granted" {
				code := 6
				if mode == "expired" {
					code = 1
				}
				cases = cases[:4]
				for i := range cases {
					cases[i].Code, cases[i].Target = code, ""
				}
			}
			runSocketSelectorCLI(t, path, cases)
			raw, err := json.Marshal(cases)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, child, "-test.run=^TestPingSelectorSocketOperatorProcess$")
			command.Dir = dir
			command.Env = append(os.Environ(), "ZEDHUB_SELECTOR_SOCKET="+path, "ZEDHUB_SELECTOR_CASES="+string(raw))
			command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{65534}}}
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("operator child: %v\n%s", err, output)
			}
			var expected []netip.Addr
			for range 2 {
				for _, tc := range cases {
					if tc.Target != "" {
						expected = append(expected, netip.MustParseAddr(tc.Target))
					}
				}
			}
			got := probe.recorded()
			if len(got) != len(expected) || int(probe.calls.Load()) != len(expected) {
				t.Fatalf("transmissions=%d want=%d", len(got), len(expected))
			}
			for i := range got {
				if got[i] != expected[i] {
					t.Fatal("selector redirected to another address")
				}
			}
		})
	}
}

func TestPingSelectorSocketOperatorProcess(t *testing.T) {
	path := os.Getenv("ZEDHUB_SELECTOR_SOCKET")
	if path == "" {
		return
	}
	if os.Geteuid() == 0 {
		t.Fatal("operator child retained root")
	}
	var cases []socketSelectorCase
	if err := json.Unmarshal([]byte(os.Getenv("ZEDHUB_SELECTOR_CASES")), &cases); err != nil {
		t.Fatal(err)
	}
	runSocketSelectorCLI(t, path, cases)
}
