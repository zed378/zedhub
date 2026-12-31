// Command memload runs synthetic enrolled agents for test/lab/memory.sh:
//   - -mode silent: enrolls and keeps connected N silent agents so a real
//     zedhubd instance sees many peers.
//   - -mode storm: enrolls and connects Q-02 scale agents (5 networks, 50 nodes
//     each), triggers a controller restart via FIFO, and records p50/p95/p100
//     reconnect times, refusals, retries, and controller /proc memory as JSON
//     without secrets, identifiers, or addresses (AB-21).
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	modeSilent = "silent"
	modeStorm  = "storm"

	defaultNetworks         = 5
	defaultNodesPerNetwork  = 50
	defaultEnrollWorkers    = 32
	defaultMaxBackoff       = 5 * time.Second
	defaultConnectTimeout   = 90 * time.Second
	defaultReconnectTimeout = 90 * time.Second
	maxCABundleBytes        = 64 << 10 // ADR-121
	maxKeysFileBytes        = 1 << 20
	maxProcStatusBytes      = 64 << 10
	maxEnrollAttempts       = 40
	clientOpIDBytes         = 16
	bytesPerKiB             = int64(1024)

	// TargetControllerRSSMaxBytes is the ADR-126 initial target at Q-02 scale.
	TargetControllerRSSMaxBytes = int64(256 * 1024 * 1024)

	TargetMet     = "target met"
	TargetMissed  = "target missed"
	TargetMissing = "measurement missing"
	NoTarget      = "no target"

	phaseConnect   = 0
	phaseReconnect = 1
)

var (
	errInvalidArgs       = errors.New("memload: invalid arguments")
	errInvalidKeysFile   = errors.New("memload: invalid keys file")
	errEnrollExhausted   = errors.New("memload: enrollment retries exhausted")
	errPermanentFailure  = errors.New("memload: non-retryable enrollment failure")
	errConnectTimeout    = errors.New("memload: connect wait timed out")
	errInvalidEnvelope   = errors.New("memload: invalid netmap envelope")
	errRestartFail       = errors.New("memload: controller restart failed")
	errMissingCA         = errors.New("memload: invalid CA bundle")
	errClientCreate      = errors.New("memload: control client init failed")
	errProcStatusInvalid = errors.New("memload: invalid proc status")
	errProcPIDInvalid    = errors.New("memload: invalid controller pid")
)

type cliConfig struct {
	mode              string
	controllerURL     string
	controllerID      string
	caFile            string
	keysFile          string
	controllerPIDFile string
	restartReqFIFO    string
	restartRespFIFO   string
	readyFile         string
	outputJSON        string
	networks          int
	nodesPerNetwork   int
	enrollWorkers     int
	connectTimeout    time.Duration
	reconnectTimeout  time.Duration
	maxBackoff        time.Duration
	holdDuration      time.Duration
}

// KeyEntry holds one network UUID, single-use pre-auth key, and local identity.
type KeyEntry struct {
	NetworkIdx int
	NetworkID  string
	Preauth    preauthkey.Key
	Identity   *keys.Identity
}

// Redact all fmt and slog output so network IDs and pre-auth keys never leak (AB-21).
func (KeyEntry) String() string             { return diag.Redacted }
func (KeyEntry) GoString() string           { return diag.Redacted }
func (KeyEntry) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (KeyEntry) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type enrolledNode struct {
	networkIdx int
	networkID  string
	nodeID     string
	identity   *keys.Identity
}

// ProcMemory holds resident memory readings from /proc/<pid>/status.
type ProcMemory struct {
	VmRSSBytes int64
	VmHWMBytes int64
	HasRSS     bool
	HasHWM     bool
}

// Complete reports whether both VmRSS and VmHWM were parsed.
func (m ProcMemory) Complete() bool {
	return m.HasRSS && m.HasHWM
}

// StormMilestones holds elapsed milliseconds from restart return until 50%, 95%,
// and 100% of nodes observed a fresh netmap epoch. Negative values mean the
// milestone was not reached before timeout.
type StormMilestones struct {
	TotalNodes       int   `json:"total_nodes"`
	ReconnectedNodes int   `json:"reconnected_nodes"`
	MissingNodes     int   `json:"missing_nodes"`
	TimeTo50PctMS    int64 `json:"time_to_50pct_ms"`
	TimeTo95PctMS    int64 `json:"time_to_95pct_ms"`
	TimeTo100PctMS   int64 `json:"time_to_100pct_ms"`
}

// StormReport is the identifier-free JSON output for -mode storm (AB-21).
type StormReport struct {
	Mode                 string          `json:"mode"`
	Networks             int             `json:"networks"`
	NodesPerNetwork      int             `json:"nodes_per_network"`
	TotalNodes           int             `json:"total_nodes"`
	EnrollElapsedMS      int64           `json:"enroll_elapsed_ms"`
	EnrollRefusals       int64           `json:"enroll_refusals"`
	EnrollRetries        int64           `json:"enroll_retries"`
	ConnectElapsedMS     int64           `json:"initial_connect_elapsed_ms"`
	ConnectRefusals      int64           `json:"connect_refusals"`
	ConnectRetries       int64           `json:"connect_retries"`
	Milestones           StormMilestones `json:"milestones"`
	ReconnectRefusals    int64           `json:"reconnect_refusals"`
	ReconnectRetries     int64           `json:"reconnect_retries"`
	ControllerRSSBefore  int64           `json:"controller_rss_before_bytes"`
	ControllerHWMBefore  int64           `json:"controller_hwm_before_bytes"`
	ControllerRSSAfter   int64           `json:"controller_rss_after_bytes"`
	ControllerHWMAfter   int64           `json:"controller_hwm_after_bytes"`
	ControllerRSSMax     int64           `json:"controller_rss_max_bytes"`
	ControllerRSSTarget  string          `json:"controller_rss_target"`
	ReconnectTimeTarget  string          `json:"reconnect_time_target"`
	RefusalsTarget       string          `json:"refusals_target"`
	ControllerMemPresent bool            `json:"controller_mem_present"`
}

// SilentReport is the identifier-free JSON output for -mode silent (AB-21).
type SilentReport struct {
	Mode             string `json:"mode"`
	Networks         int    `json:"networks"`
	NodesPerNetwork  int    `json:"nodes_per_network"`
	TotalNodes       int    `json:"total_nodes"`
	ConnectedNodes   int    `json:"connected_nodes"`
	EnrollElapsedMS  int64  `json:"enroll_elapsed_ms"`
	EnrollRefusals   int64  `json:"enroll_refusals"`
	EnrollRetries    int64  `json:"enroll_retries"`
	ConnectElapsedMS int64  `json:"initial_connect_elapsed_ms"`
}

// RetryCounters tracks refusals and retries without exposing identifiers (AB-21).
type RetryCounters struct {
	Refusals atomic.Int64
	Retries  atomic.Int64
}

// BackoffConfig bounds full-jitter retry delays (ADR-046).
type BackoffConfig struct {
	Initial time.Duration
	Max     time.Duration
	Jitter  func(max time.Duration) time.Duration
}

// Delay computes a bounded full-jitter delay for attempt >= 0.
func (b BackoffConfig) Delay(attempt int) time.Duration {
	initial := b.Initial
	if initial <= 0 {
		initial = 100 * time.Millisecond
	}
	maxCap := b.Max
	if maxCap <= 0 {
		maxCap = 5 * time.Second
	}
	if maxCap < initial {
		maxCap = initial
	}
	if attempt < 0 {
		attempt = 0
	}
	shift := min(attempt, 10)
	capDur := initial << shift
	if capDur <= 0 || capDur > maxCap {
		capDur = maxCap
	}
	if b.Jitter != nil {
		d := b.Jitter(capDur)
		if d < 0 {
			return 0
		}
		if d > capDur {
			return capDur
		}
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(capDur)+1))
	if err != nil {
		return capDur
	}
	return time.Duration(n.Int64())
}

// NetmapObservation is a secret-free snapshot of one simulated node's state.
type NetmapObservation struct {
	HistoryEpoch    uint64
	Seq             uint64
	FirstSnapshotAt time.Time
	MinEpochBase    uint64
	ReconnectAt     time.Time
}

// NetmapTracker implements control.NetmapHandler and records arrival timestamps
// without retaining peer data or identifiers (AB-21).
type NetmapTracker struct {
	now      func() time.Time
	onUpdate func()

	mu              sync.Mutex
	historyEpoch    uint64
	seq             uint64
	firstSnapshotAt time.Time
	minEpochBase    uint64
	reconnectAt     time.Time
}

var _ control.NetmapHandler = (*NetmapTracker)(nil)

func NewNetmapTracker(now func() time.Time, onUpdate func()) *NetmapTracker {
	if now == nil {
		now = time.Now
	}
	return &NetmapTracker{now: now, onUpdate: onUpdate}
}

func (*NetmapTracker) String() string             { return diag.Redacted }
func (*NetmapTracker) GoString() string           { return diag.Redacted }
func (*NetmapTracker) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (*NetmapTracker) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

func (t *NetmapTracker) BuildSubscribeRequest(_ context.Context, ver controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	t.mu.Lock()
	epoch, seq := t.historyEpoch, t.seq
	t.mu.Unlock()
	return &controlv1.SubscribeNetmapRequest{
		ProtocolMajor:    ver.Major,
		ProtocolMinor:    ver.Minor,
		LastHistoryEpoch: epoch,
		LastSeq:          seq,
	}, nil
}

func (t *NetmapTracker) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	if env == nil {
		return errInvalidEnvelope
	}
	ts := t.now()
	t.mu.Lock()
	t.historyEpoch = env.GetHistoryEpoch()
	t.seq = env.GetSeq()
	if env.GetSnapshot() != nil {
		if t.firstSnapshotAt.IsZero() {
			t.firstSnapshotAt = ts
		}
		if t.minEpochBase > 0 && (t.historyEpoch>>32) > t.minEpochBase && t.reconnectAt.IsZero() {
			t.reconnectAt = ts
		}
	}
	notify := t.onUpdate
	t.mu.Unlock()
	if notify != nil {
		notify()
	}
	return nil
}

func (t *NetmapTracker) Observation() NetmapObservation {
	t.mu.Lock()
	defer t.mu.Unlock()
	return NetmapObservation{
		HistoryEpoch:    t.historyEpoch,
		Seq:             t.seq,
		FirstSnapshotAt: t.firstSnapshotAt,
		MinEpochBase:    t.minEpochBase,
		ReconnectAt:     t.reconnectAt,
	}
}

func (t *NetmapTracker) ArmReconnect(minEpochBase uint64) {
	t.mu.Lock()
	t.minEpochBase = minEpochBase
	t.reconnectAt = time.Time{}
	t.mu.Unlock()
}

type fleetHandle struct {
	trackers          []*NetmapTracker
	connectRefusals   atomic.Int64
	connectRetries    atomic.Int64
	reconnectRefusals atomic.Int64
	reconnectRetries  atomic.Int64
	phase             atomic.Int32
	stop              func()
}

// ComputeMilestones returns elapsed milliseconds from t0 to 50%, 95%, and 100%
// completion using ceiling rank over total nodes. Unreached milestones are -1.
func ComputeMilestones(t0 time.Time, timestamps []time.Time, total int) StormMilestones {
	out := StormMilestones{
		TotalNodes:     total,
		TimeTo50PctMS:  -1,
		TimeTo95PctMS:  -1,
		TimeTo100PctMS: -1,
	}
	if total <= 0 {
		return out
	}
	deltas := make([]int64, 0, len(timestamps))
	for _, ts := range timestamps {
		if ts.IsZero() {
			continue
		}
		d := max(ts.Sub(t0).Milliseconds(), int64(0))
		deltas = append(deltas, d)
	}
	slices.Sort(deltas)
	out.ReconnectedNodes = len(deltas)
	out.MissingNodes = max(total-len(deltas), 0)

	rank := func(pct int) int {
		idx := (total*pct + 99) / 100
		if idx < 1 {
			idx = 1
		}
		return idx
	}
	if r := rank(50); r <= len(deltas) {
		out.TimeTo50PctMS = deltas[r-1]
	}
	if r := rank(95); r <= len(deltas) {
		out.TimeTo95PctMS = deltas[r-1]
	}
	if r := rank(100); r <= len(deltas) {
		out.TimeTo100PctMS = deltas[r-1]
	}
	return out
}

// EvaluateControllerRSS compares resident memory against the ADR-126 256 MiB target.
func EvaluateControllerRSS(rssBytes int64, valid bool) string {
	if !valid || rssBytes < 0 {
		return TargetMissing
	}
	if rssBytes <= TargetControllerRSSMaxBytes {
		return TargetMet
	}
	return TargetMissed
}

// ParseProcStatus extracts VmRSS and VmHWM (kB) from Linux /proc/<pid>/status.
func ParseProcStatus(r io.Reader) (ProcMemory, error) {
	if r == nil {
		return ProcMemory{}, errProcStatusInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxProcStatusBytes+1))
	if err != nil || len(raw) > maxProcStatusBytes {
		return ProcMemory{}, errProcStatusInvalid
	}
	var mem ProcMemory
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			v, err := parseProcKiB(strings.TrimSpace(strings.TrimPrefix(line, "VmRSS:")))
			if err != nil {
				return ProcMemory{}, err
			}
			mem.VmRSSBytes = v
			mem.HasRSS = true
		case strings.HasPrefix(line, "VmHWM:"):
			v, err := parseProcKiB(strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:")))
			if err != nil {
				return ProcMemory{}, err
			}
			mem.VmHWMBytes = v
			mem.HasHWM = true
		}
	}
	if scanner.Err() != nil || !mem.Complete() {
		return ProcMemory{}, errProcStatusInvalid
	}
	return mem, nil
}

func parseProcKiB(field string) (int64, error) {
	parts := strings.Fields(field)
	if len(parts) != 2 || parts[1] != "kB" {
		return 0, errProcStatusInvalid
	}
	kib, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || kib < 0 || kib > math.MaxInt64/bytesPerKiB {
		return 0, errProcStatusInvalid
	}
	return kib * bytesPerKiB, nil
}

// ReadProcMemory reads VmRSS and VmHWM for pid from /proc/<pid>/status.
func ReadProcMemory(pid int) (ProcMemory, error) {
	if pid <= 0 {
		return ProcMemory{}, errProcPIDInvalid
	}
	path := fmt.Sprintf("/proc/%d/status", pid)
	// #nosec G304 -- pid is validated positive and path is fixed to /proc/<pid>/status.
	f, err := os.Open(path)
	if err != nil {
		return ProcMemory{}, errProcStatusInvalid
	}
	defer func() { _ = f.Close() }()
	return ParseProcStatus(f)
}

// ParseKeysFile parses "<network-uuid> <preauth-key>" lines without echoing values on error.
func ParseKeysFile(r io.Reader, wantNetworks, wantPerNetwork int) ([]KeyEntry, error) {
	if r == nil || wantNetworks <= 0 || wantPerNetwork <= 0 {
		return nil, errInvalidKeysFile
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxKeysFileBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > maxKeysFileBytes {
		return nil, errInvalidKeysFile
	}

	totalWant := wantNetworks * wantPerNetwork
	entries := make([]KeyEntry, 0, totalWant)
	netIndex := make(map[string]int, wantNetworks)
	netCounts := make(map[string]int, wantNetworks)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, errInvalidKeysFile
		}
		if controlproto.ValidateCanonicalUUID(fields[0]) != nil {
			return nil, errInvalidKeysFile
		}
		key, err := preauthkey.Parse(fields[1])
		if err != nil {
			return nil, errInvalidKeysFile
		}
		idx, seen := netIndex[fields[0]]
		if !seen {
			if len(netIndex) >= wantNetworks {
				return nil, errInvalidKeysFile
			}
			idx = len(netIndex)
			netIndex[fields[0]] = idx
		}
		if netCounts[fields[0]] >= wantPerNetwork {
			return nil, errInvalidKeysFile
		}
		netCounts[fields[0]]++
		entries = append(entries, KeyEntry{
			NetworkIdx: idx,
			NetworkID:  fields[0],
			Preauth:    key,
		})
	}
	if scanner.Err() != nil || len(entries) != totalWant || len(netIndex) != wantNetworks {
		return nil, errInvalidKeysFile
	}
	return entries, nil
}

// IsRetryableEnrollError matches controller rate/capacity rejections without string matching.
func IsRetryableEnrollError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	switch status.Code(err) {
	case codes.ResourceExhausted, codes.Unavailable, codes.DeadlineExceeded, codes.Aborted:
		return true
	case codes.Unauthenticated, codes.PermissionDenied, codes.InvalidArgument, codes.FailedPrecondition, codes.AlreadyExists:
		return false
	}
	switch control.AttemptCategory(err) {
	case "dial_failed", "stream_closed":
		return true
	case "tls_error", "auth_failed", "version_refused", "canceled":
		return false
	}
	return true
}

func enrollAll(
	ctx context.Context,
	entries []KeyEntry,
	out []enrolledNode,
	enrollFn func(context.Context, KeyEntry, []byte) (*controlv1.SelfNode, error),
	counters *RetryCounters,
	backoff BackoffConfig,
	waitFn func(context.Context, time.Duration) error,
	workers int,
) error {
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan int, len(entries))
	for i := range entries {
		jobs <- i
	}
	close(jobs)

	if workers > len(entries) {
		workers = len(entries)
	}
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if workCtx.Err() != nil {
					return
				}
				opID := make([]byte, clientOpIDBytes)
				if _, err := rand.Read(opID); err != nil {
					select {
					case errCh <- errEnrollExhausted:
					default:
					}
					cancel()
					return
				}
				entry := entries[idx]
				var self *controlv1.SelfNode
				var err error
				for attempt := 0; attempt < maxEnrollAttempts; attempt++ {
					if workCtx.Err() != nil {
						return
					}
					self, err = enrollFn(workCtx, entry, opID)
					if err == nil {
						break
					}
					if counters != nil {
						counters.Refusals.Add(1)
					}
					if !IsRetryableEnrollError(err) {
						err = fmt.Errorf("%w (%s)", errPermanentFailure, control.AttemptCategory(err))
						break
					}
					if attempt+1 >= maxEnrollAttempts {
						err = errEnrollExhausted
						break
					}
					if counters != nil {
						counters.Retries.Add(1)
					}
					if wErr := waitFn(workCtx, backoff.Delay(attempt)); wErr != nil {
						err = wErr
						break
					}
				}
				if err != nil {
					select {
					case errCh <- err:
					default:
					}
					cancel()
					return
				}
				// Clear pre-auth key material once enrollment commits (AB-21).
				entries[idx].Preauth = preauthkey.Key{}
				out[idx] = enrolledNode{
					networkIdx: entry.NetworkIdx,
					networkID:  entry.NetworkID,
					nodeID:     self.GetNodeId(),
					identity:   entry.Identity,
				}
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return ctx.Err()
	}
}

func startRealFleet(
	parentCtx context.Context,
	cfg cliConfig,
	roots *x509.CertPool,
	nodes []enrolledNode,
	onNotify func(),
) (*fleetHandle, error) {
	fleetCtx, cancel := context.WithCancel(parentCtx)
	handle := &fleetHandle{
		trackers: make([]*NetmapTracker, len(nodes)),
	}
	var wg sync.WaitGroup
	handle.stop = func() {
		cancel()
		wg.Wait()
	}

	for i, n := range nodes {
		tracker := NewNetmapTracker(time.Now, onNotify)
		handle.trackers[i] = tracker
		auth, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{
			Identity:     n.identity,
			ControllerID: cfg.controllerID,
			NetworkID:    n.networkID,
			NodeID:       n.nodeID,
		})
		if err != nil {
			handle.stop()
			return nil, errClientCreate
		}
		client, err := control.NewClient(control.ClientConfig{
			ControllerURL: cfg.controllerURL,
			RootCAs:       roots,
			Authenticator: auth,
			NetmapHandler: tracker,
			AttemptObserver: func(err error) {
				if control.AttemptCategory(err) == "canceled" {
					return
				}
				if handle.phase.Load() == phaseReconnect {
					handle.reconnectRefusals.Add(1)
				} else {
					handle.connectRefusals.Add(1)
				}
			},
			WaitBackoff: func(wCtx context.Context, d time.Duration) error {
				if handle.phase.Load() == phaseReconnect {
					handle.reconnectRetries.Add(1)
				} else {
					handle.connectRetries.Add(1)
				}
				if d > cfg.maxBackoff {
					d = cfg.maxBackoff
				}
				return waitTimerContext(wCtx, d)
			},
		})
		if err != nil {
			handle.stop()
			return nil, errClientCreate
		}
		wg.Add(1)
		go func(c *control.Client) {
			defer wg.Done()
			_ = c.Run(fleetCtx)
		}(client)
	}
	return handle, nil
}

func waitForSnapshots(
	ctx context.Context,
	updated <-chan struct{},
	trackers []*NetmapTracker,
	reconnect bool,
	timeout time.Duration,
) ([]time.Time, bool, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	collect := func() ([]time.Time, int) {
		ts := make([]time.Time, len(trackers))
		count := 0
		for i, tr := range trackers {
			obs := tr.Observation()
			var at time.Time
			if reconnect {
				at = obs.ReconnectAt
			} else {
				at = obs.FirstSnapshotAt
			}
			ts[i] = at
			if !at.IsZero() {
				count++
			}
		}
		return ts, count
	}

	for {
		ts, count := collect()
		if count == len(trackers) {
			return ts, true, nil
		}
		select {
		case <-updated:
		case <-timer.C:
			return ts, false, nil
		case <-ctx.Done():
			return ts, false, ctx.Err()
		}
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runCLI(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	roots, err := loadCABundle(cfg.caFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	keyEntries, err := loadKeysFile(cfg.keysFile, cfg.networks, cfg.nodesPerNetwork)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	for i := range keyEntries {
		id, genErr := keys.Generate()
		if genErr != nil {
			_, _ = fmt.Fprintln(stderr, "memload: failed to generate synthetic identity")
			return 1
		}
		keyEntries[i].Identity = id
	}

	enrollFn := func(eCtx context.Context, entry KeyEntry, clientOpID []byte) (*controlv1.SelfNode, error) {
		return control.Enroll(eCtx, control.EnrollmentConfig{
			ControllerURL: cfg.controllerURL,
			RootCAs:       roots,
			Identity:      entry.Identity,
			PreAuthKey:    entry.Preauth,
			ControllerID:  cfg.controllerID,
			NetworkID:     entry.NetworkID,
			ClientOpID:    clientOpID,
		})
	}

	var enrollCounters RetryCounters
	enrolled := make([]enrolledNode, len(keyEntries))
	enrollStart := time.Now()
	if err := enrollAll(ctx, keyEntries, enrolled, enrollFn, &enrollCounters, BackoffConfig{
		Initial: 200 * time.Millisecond,
		Max:     cfg.maxBackoff,
	}, waitTimerContext, cfg.enrollWorkers); err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	enrollElapsed := max(time.Since(enrollStart), 0)

	updated := make(chan struct{}, len(enrolled)+16)
	onNotify := func() {
		select {
		case updated <- struct{}{}:
		default:
		}
	}
	connectStart := time.Now()
	fleet, err := startRealFleet(ctx, cfg, roots, enrolled, onNotify)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	defer fleet.stop()

	_, allConn, err := waitForSnapshots(ctx, updated, fleet.trackers, false, cfg.connectTimeout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if !allConn {
		_, _ = fmt.Fprintln(stderr, errConnectTimeout.Error())
		return 1
	}
	connectElapsed := max(time.Since(connectStart), 0)

	if cfg.mode == modeSilent {
		return runSilent(ctx, cfg, len(enrolled), enrollElapsed, &enrollCounters, connectElapsed, stdout, stderr)
	}
	return runStorm(ctx, cfg, fleet, updated, enrollElapsed, &enrollCounters, connectElapsed, stdout, stderr)
}

func runSilent(
	ctx context.Context,
	cfg cliConfig,
	connected int,
	enrollElapsed time.Duration,
	enrollCounters *RetryCounters,
	connectElapsed time.Duration,
	stdout, stderr io.Writer,
) int {
	if cfg.readyFile != "" {
		content := fmt.Sprintf("READY %d\n", connected)
		if err := os.WriteFile(cfg.readyFile, []byte(content), 0o600); err != nil {
			_, _ = fmt.Fprintln(stderr, "memload: failed to write ready file")
			return 1
		}
	}
	if cfg.holdDuration > 0 {
		_ = waitTimerContext(ctx, cfg.holdDuration)
	} else {
		<-ctx.Done()
	}

	report := SilentReport{
		Mode:             modeSilent,
		Networks:         cfg.networks,
		NodesPerNetwork:  cfg.nodesPerNetwork,
		TotalNodes:       cfg.networks * cfg.nodesPerNetwork,
		ConnectedNodes:   connected,
		EnrollElapsedMS:  enrollElapsed.Milliseconds(),
		EnrollRefusals:   enrollCounters.Refusals.Load(),
		EnrollRetries:    enrollCounters.Retries.Load(),
		ConnectElapsedMS: connectElapsed.Milliseconds(),
	}
	return writeJSON(cfg.outputJSON, stdout, stderr, report)
}

func runStorm(
	ctx context.Context,
	cfg cliConfig,
	fleet *fleetHandle,
	updated <-chan struct{},
	enrollElapsed time.Duration,
	enrollCounters *RetryCounters,
	connectElapsed time.Duration,
	stdout, stderr io.Writer,
) int {
	pid, err := readPIDFile(cfg.controllerPIDFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	memBefore, memBeforeErr := ReadProcMemory(pid)

	var maxEpochBase uint64
	for _, tr := range fleet.trackers {
		if base := tr.Observation().HistoryEpoch >> 32; base > maxEpochBase {
			maxEpochBase = base
		}
	}
	for _, tr := range fleet.trackers {
		tr.ArmReconnect(maxEpochBase)
	}
	fleet.phase.Store(phaseReconnect)

	newPID, err := sendFIFOCommand(ctx, cfg.restartReqFIFO, cfg.restartRespFIFO, "RESTART")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if newPID > 0 {
		pid = newPID
	}
	restartStart := time.Now()
	ts, _, err := waitForSnapshots(ctx, updated, fleet.trackers, true, cfg.reconnectTimeout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	milestones := ComputeMilestones(restartStart, ts, len(fleet.trackers))

	memAfter, memAfterErr := ReadProcMemory(pid)
	memOK := memBeforeErr == nil && memBefore.Complete() && memAfterErr == nil && memAfter.Complete()
	maxRSS := int64(-1)
	if memOK {
		maxRSS = max(memBefore.VmRSSBytes, memAfter.VmRSSBytes)
	}
	report := StormReport{
		Mode:                 modeStorm,
		Networks:             cfg.networks,
		NodesPerNetwork:      cfg.nodesPerNetwork,
		TotalNodes:           len(fleet.trackers),
		EnrollElapsedMS:      enrollElapsed.Milliseconds(),
		EnrollRefusals:       enrollCounters.Refusals.Load(),
		EnrollRetries:        enrollCounters.Retries.Load(),
		ConnectElapsedMS:     connectElapsed.Milliseconds(),
		ConnectRefusals:      fleet.connectRefusals.Load(),
		ConnectRetries:       fleet.connectRetries.Load(),
		Milestones:           milestones,
		ReconnectRefusals:    fleet.reconnectRefusals.Load(),
		ReconnectRetries:     fleet.reconnectRetries.Load(),
		ControllerRSSBefore:  memBefore.VmRSSBytes,
		ControllerHWMBefore:  memBefore.VmHWMBytes,
		ControllerRSSAfter:   memAfter.VmRSSBytes,
		ControllerHWMAfter:   memAfter.VmHWMBytes,
		ControllerRSSMax:     maxRSS,
		ControllerRSSTarget:  EvaluateControllerRSS(maxRSS, memOK),
		ReconnectTimeTarget:  NoTarget,
		RefusalsTarget:       NoTarget,
		ControllerMemPresent: memOK,
	}
	return writeJSON(cfg.outputJSON, stdout, stderr, report)
}

func writeJSON(path string, stdout, stderr io.Writer, v any) int {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "memload: failed to encode json")
		return 1
	}
	data = append(data, '\n')
	if path != "" {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			_, _ = fmt.Fprintln(stderr, "memload: failed to write output json")
			return 1
		}
		return 0
	}
	if _, err := stdout.Write(data); err != nil {
		return 1
	}
	return 0
}

func sendFIFOCommand(ctx context.Context, reqPath, respPath, command string) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	// #nosec G304 -- FIFO paths are validated absolute paths owned by memory.sh.
	reqFile, err := os.OpenFile(reqPath, os.O_WRONLY, 0)
	if err != nil {
		return 0, errRestartFail
	}
	_, wErr := fmt.Fprintf(reqFile, "%s\n", command)
	cErr := reqFile.Close()
	if wErr != nil || cErr != nil {
		return 0, errRestartFail
	}

	// #nosec G304 -- FIFO paths are validated absolute paths owned by memory.sh.
	respFile, err := os.Open(respPath)
	if err != nil {
		return 0, errRestartFail
	}
	defer func() { _ = respFile.Close() }()

	scanner := bufio.NewScanner(io.LimitReader(respFile, 256))
	if !scanner.Scan() {
		return 0, errRestartFail
	}
	line := strings.TrimSpace(scanner.Text())
	if line == "OK" {
		return 0, nil
	}
	if strings.HasPrefix(line, "OK ") {
		pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "OK ")))
		if err != nil || pid <= 0 {
			return 0, errRestartFail
		}
		return pid, nil
	}
	return 0, errRestartFail
}

func loadCABundle(path string) (*x509.CertPool, error) {
	// #nosec G304 -- path is validated absolute path supplied by the lab harness.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, errMissingCA
	}
	defer func() { _ = f.Close() }()
	pemBytes, err := io.ReadAll(io.LimitReader(f, maxCABundleBytes+1))
	if err != nil || len(pemBytes) == 0 || len(pemBytes) > maxCABundleBytes {
		return nil, errMissingCA
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errMissingCA
	}
	return pool, nil
}

func loadKeysFile(path string, wantNetworks, wantPerNetwork int) ([]KeyEntry, error) {
	// #nosec G304 -- path is validated absolute path supplied by the lab harness.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, errInvalidKeysFile
	}
	defer func() { _ = f.Close() }()
	return ParseKeysFile(f, wantNetworks, wantPerNetwork)
}

func readPIDFile(path string) (int, error) {
	// #nosec G304 -- path is validated absolute path supplied by the lab harness.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return 0, errProcPIDInvalid
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 65))
	if err != nil || len(raw) > 64 {
		return 0, errProcPIDInvalid
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, errProcPIDInvalid
	}
	return pid, nil
}

func parseArgs(args []string) (cliConfig, error) {
	fs := flag.NewFlagSet("memload", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg cliConfig
	fs.StringVar(&cfg.mode, "mode", modeStorm, "mode: silent or storm")
	fs.StringVar(&cfg.controllerURL, "controller-url", "", "controller HTTPS URL")
	fs.StringVar(&cfg.controllerID, "controller-id", "", "controller ID")
	fs.StringVar(&cfg.caFile, "ca-file", "", "absolute path to CA bundle")
	fs.StringVar(&cfg.keysFile, "keys-file", "", "absolute path to network/pre-auth key file")
	fs.StringVar(&cfg.controllerPIDFile, "controller-pid-file", "", "absolute path to controller PID file (storm)")
	fs.StringVar(&cfg.restartReqFIFO, "restart-req-fifo", "", "absolute path to restart request FIFO (storm)")
	fs.StringVar(&cfg.restartRespFIFO, "restart-resp-fifo", "", "absolute path to restart response FIFO (storm)")
	fs.StringVar(&cfg.readyFile, "ready-file", "", "optional absolute path to write READY marker (silent)")
	fs.StringVar(&cfg.outputJSON, "output-json", "", "optional absolute path to write JSON output")
	fs.IntVar(&cfg.networks, "networks", defaultNetworks, "number of networks")
	fs.IntVar(&cfg.nodesPerNetwork, "nodes-per-network", defaultNodesPerNetwork, "nodes per network")
	fs.IntVar(&cfg.enrollWorkers, "enroll-workers", defaultEnrollWorkers, "concurrent enrollment workers")
	fs.DurationVar(&cfg.connectTimeout, "connect-timeout", defaultConnectTimeout, "initial connect timeout")
	fs.DurationVar(&cfg.reconnectTimeout, "reconnect-timeout", defaultReconnectTimeout, "reconnect storm timeout")
	fs.DurationVar(&cfg.maxBackoff, "max-backoff", defaultMaxBackoff, "maximum retry backoff")
	fs.DurationVar(&cfg.holdDuration, "hold-duration", 0, "optional duration to hold silent connections before exiting")

	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.mode != modeSilent && cfg.mode != modeStorm {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.networks <= 0 || cfg.nodesPerNetwork <= 0 || cfg.enrollWorkers <= 0 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.networks*cfg.nodesPerNetwork > controlproto.MaxControllerStreams {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.connectTimeout <= 0 || cfg.reconnectTimeout <= 0 || cfg.maxBackoff <= 0 || cfg.holdDuration < 0 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.controllerURL == "" || cfg.controllerID == "" {
		return cliConfig{}, errInvalidArgs
	}
	for _, p := range []string{cfg.caFile, cfg.keysFile} {
		if !isSafeAbsPath(p) {
			return cliConfig{}, errInvalidArgs
		}
	}
	if cfg.readyFile != "" && !isSafeAbsPath(cfg.readyFile) {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.outputJSON != "" && !isSafeAbsPath(cfg.outputJSON) {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.mode == modeStorm {
		for _, p := range []string{cfg.controllerPIDFile, cfg.restartReqFIFO, cfg.restartRespFIFO} {
			if !isSafeAbsPath(p) {
				return cliConfig{}, errInvalidArgs
			}
		}
	}
	return cfg, nil
}

func isSafeAbsPath(p string) bool {
	return p != "" && strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\r\n\t")
}

func waitTimerContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
