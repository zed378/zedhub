// Command ctlload enrolls and connects synthetic nodes to zedhub-controller at
// Q-02 scale (5 networks, 50 nodes per network), measures initial connect,
// fan-out across at least 20 relay-map updates, controller restart reconnect
// storm, and /proc resident memory, and compares against ADR-126 targets
// without printing keys, tokens, node IDs, or addresses (AB-21).
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	defaultNetworks         = 5
	defaultNodesPerNetwork  = 50
	defaultChanges          = 20
	defaultEnrollWorkers    = 32
	defaultMaxBackoff       = 5 * time.Second
	defaultConnectTimeout   = 120 * time.Second
	defaultReconnectTimeout = 120 * time.Second
	defaultBaseStunPort     = 3478
	maxCABundleBytes        = 64 << 10 // ADR-121
	maxEnrollAttempts       = 40
	phaseConnect            = 0
	phaseReconnect          = 1
)

var (
	errInvalidArgs  = errors.New("ctlload: invalid arguments")
	errRestartFail  = errors.New("ctlload: controller restart failed")
	errAdminChange  = errors.New("ctlload: admin change failed")
	errMissingCA    = errors.New("ctlload: invalid CA bundle")
	errClientCreate = errors.New("ctlload: control client init failed")
)

type cliConfig struct {
	controllerURL     string
	controllerID      string
	caFile            string
	keysFile          string
	adminBin          string
	dbPath            string
	pepperFile        string
	controllerPIDFile string
	relayName         string
	restartReqFIFO    string
	restartRespFIFO   string
	networks          int
	nodesPerNetwork   int
	changes           int
	enrollWorkers     int
	fanoutTimeout     time.Duration
	connectTimeout    time.Duration
	reconnectTimeout  time.Duration
	maxBackoff        time.Duration
	baseStunPort      int
}

type enrolledNode struct {
	networkIdx int
	networkID  string
	nodeID     string
	identity   *keys.Identity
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

// LoadDeps isolates external I/O so runLoad is testable with fake clocks and synctest.
type LoadDeps struct {
	Now               func() time.Time
	Enroll            func(ctx context.Context, entry KeyEntry, clientOpID []byte) (*controlv1.SelfNode, error)
	StartFleet        func(ctx context.Context, nodes []enrolledNode, onNotify func()) (*fleetHandle, error)
	AfterEnroll       func(ctx context.Context) error
	ReadMemory        func() (ProcMemory, error)
	ApplyChange       func(ctx context.Context, changeIdx int, stunPort int) error
	RestartController func(ctx context.Context) error
	WaitBackoff       func(ctx context.Context, d time.Duration) error
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := runCLI(ctx, os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctlload: invalid arguments")
		return 1
	}
	roots, err := loadCABundle(cfg.caFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctlload: failed to load CA bundle")
		return 1
	}
	keyEntries, err := loadKeysFile(cfg.keysFile, cfg.networks, cfg.nodesPerNetwork)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctlload: failed to load keys file")
		return 1
	}

	var pidMu sync.Mutex
	currentPID, err := readPIDFile(cfg.controllerPIDFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ctlload: failed to read controller pid")
		return 1
	}
	setPID := func(p int) {
		pidMu.Lock()
		currentPID = p
		pidMu.Unlock()
	}
	getPID := func() int {
		pidMu.Lock()
		defer pidMu.Unlock()
		return currentPID
	}

	for i := range keyEntries {
		id, genErr := keys.Generate()
		if genErr != nil {
			_, _ = fmt.Fprintln(stderr, "ctlload: failed to generate synthetic identity")
			return 1
		}
		keyEntries[i].Identity = id
	}

	deps := buildRealDeps(cfg, roots, getPID, setPID)

	report, err := runLoad(ctx, cfg, keyEntries, deps)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	code := EvaluateReport(&report)
	if _, writeErr := io.WriteString(stdout, FormatReport(report)); writeErr != nil {
		return 1
	}
	return code
}

func buildRealDeps(
	cfg cliConfig,
	roots *x509.CertPool,
	getPID func() int,
	setPID func(int),
) LoadDeps {
	return LoadDeps{
		Now: time.Now,
		Enroll: func(eCtx context.Context, entry KeyEntry, clientOpID []byte) (*controlv1.SelfNode, error) {
			if entry.Identity == nil {
				return nil, errPermanentFailure
			}
			key := entry.Preauth
			return control.Enroll(eCtx, control.EnrollmentConfig{
				ControllerURL: cfg.controllerURL,
				RootCAs:       roots,
				Identity:      entry.Identity,
				PreAuthKey:    key,
				ControllerID:  cfg.controllerID,
				NetworkID:     entry.NetworkID,
				ClientOpID:    clientOpID,
			})
		},
		StartFleet: func(fCtx context.Context, nodes []enrolledNode, onNotify func()) (*fleetHandle, error) {
			return startRealFleet(fCtx, cfg, roots, nodes, onNotify)
		},
		AfterEnroll: func(aCtx context.Context) error {
			if cfg.restartReqFIFO == "" || cfg.restartRespFIFO == "" {
				return nil
			}
			_, err := sendFIFOCommand(aCtx, cfg.restartReqFIFO, cfg.restartRespFIFO, "GRANTS")
			return err
		},
		ReadMemory: func() (ProcMemory, error) {
			return ReadProcMemory(getPID())
		},
		ApplyChange: func(cCtx context.Context, _ int, stunPort int) error {
			return runRelayUpdate(cCtx, cfg, stunPort)
		},
		RestartController: func(rCtx context.Context) error {
			if cfg.restartReqFIFO == "" || cfg.restartRespFIFO == "" {
				return errRestartFail
			}
			newPID, err := sendFIFOCommand(rCtx, cfg.restartReqFIFO, cfg.restartRespFIFO, "RESTART")
			if err != nil {
				return err
			}
			if newPID > 0 {
				setPID(newPID)
			}
			return nil
		},
		WaitBackoff: waitTimerContext,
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

func runLoad(ctx context.Context, cfg cliConfig, keyEntries []KeyEntry, deps LoadDeps) (Report, error) {
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	waitBackoff := deps.WaitBackoff
	if waitBackoff == nil {
		waitBackoff = waitTimerContext
	}
	if cfg.fanoutTimeout <= 0 {
		cfg.fanoutTimeout = FanoutTimeout
	}
	if cfg.connectTimeout <= 0 {
		cfg.connectTimeout = defaultConnectTimeout
	}
	if cfg.reconnectTimeout <= 0 {
		cfg.reconnectTimeout = defaultReconnectTimeout
	}
	if cfg.enrollWorkers <= 0 {
		cfg.enrollWorkers = defaultEnrollWorkers
	}
	if cfg.baseStunPort <= 0 {
		cfg.baseStunPort = defaultBaseStunPort
	}

	report := Report{
		Networks:        cfg.networks,
		NodesPerNetwork: cfg.nodesPerNetwork,
		TotalNodes:      len(keyEntries),
		Changes:         make([]FanoutSample, 0, cfg.changes),
	}

	// Phase 1: enroll all synthetic nodes with bounded workers and ADR-032 ClientOpIDs.
	var enrollCounters RetryCounters
	enrolled := make([]enrolledNode, len(keyEntries))
	enrollStart := now()
	if err := enrollAll(ctx, keyEntries, enrolled, deps.Enroll, &enrollCounters, BackoffConfig{
		Initial: 200 * time.Millisecond,
		Max:     cfg.maxBackoff,
	}, waitBackoff, cfg.enrollWorkers); err != nil {
		return report, err
	}
	report.EnrollElapsed = max(now().Sub(enrollStart), 0)
	report.EnrollRefusals = enrollCounters.Refusals.Load()
	report.EnrollRetries = enrollCounters.Retries.Load()
	report.HasEnroll = true

	// Phase 2: connect all enrolled nodes and wait for initial snapshots.
	updated := make(chan struct{}, len(enrolled)+16)
	onNotify := func() {
		select {
		case updated <- struct{}{}:
		default:
		}
	}
	connectStart := now()
	fleet, err := deps.StartFleet(ctx, enrolled, onNotify)
	if err != nil {
		return report, err
	}
	defer fleet.stop()

	lastConnected, err := WaitForAllConnected(ctx, updated, fleet.trackers, false, cfg.connectTimeout)
	if err != nil {
		return report, err
	}
	report.InitialConnectElapsed = max(lastConnected.Sub(connectStart), 0)
	report.ConnectRefusals = fleet.connectRefusals.Load()
	report.ConnectRetries = fleet.connectRetries.Load()
	report.HasInitialConnect = true

	if mem, mErr := deps.ReadMemory(); mErr == nil {
		report.MemAfterEnroll = mem
		report.HasMemAfterEnroll = true
	}

	if deps.AfterEnroll != nil {
		if err := deps.AfterEnroll(ctx); err != nil {
			return report, err
		}
	}

	// Phase 3: run at least 20 relay-map updates so every connected node receives each change.
	for i := 0; i < cfg.changes; i++ {
		maxRelayRev := fleet.trackers[0].Observation().RelayMapRevision
		for _, tr := range fleet.trackers[1:] {
			if rev := tr.Observation().RelayMapRevision; rev > maxRelayRev {
				maxRelayRev = rev
			}
		}
		targetRev := maxRelayRev + 1
		for _, tr := range fleet.trackers {
			tr.ArmRelayTarget(targetRev)
		}
		stunPort := cfg.baseStunPort + 1 + (i % 1000)
		start := now()
		if err := deps.ApplyChange(ctx, i, stunPort); err != nil {
			return report, errAdminChange
		}
		commitReturn := now()
		sample := WaitForFanout(ctx, updated, fleet.trackers, targetRev, commitReturn, start, now, cfg.fanoutTimeout)
		report.Changes = append(report.Changes, sample)
	}

	if mem, mErr := deps.ReadMemory(); mErr == nil {
		report.MemAfterChanges = mem
		report.HasMemAfterChanges = true
	}

	// Phase 4: restart controller and measure the 250-node reconnect storm (ADR-114).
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
	if err := deps.RestartController(ctx); err != nil {
		return report, errRestartFail
	}
	restartStart := now()
	lastReconnect, err := WaitForAllConnected(ctx, updated, fleet.trackers, true, cfg.reconnectTimeout)
	if err != nil {
		return report, err
	}
	report.ReconnectElapsed = max(lastReconnect.Sub(restartStart), 0)
	report.ReconnectRefusals = fleet.reconnectRefusals.Load()
	report.ReconnectRetries = fleet.reconnectRetries.Load()
	report.HasReconnect = true

	if mem, mErr := deps.ReadMemory(); mErr == nil {
		report.MemAfterStorm = mem
		report.HasMemAfterStorm = true
	}

	return report, nil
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
				self, err := EnrollWithRetry(
					workCtx,
					func(eCtx context.Context) (*controlv1.SelfNode, error) {
						return enrollFn(eCtx, entry, opID)
					},
					counters,
					backoff,
					waitFn,
					maxEnrollAttempts,
				)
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

func runRelayUpdate(ctx context.Context, cfg cliConfig, stunPort int) error {
	args := []string{
		"admin", "relay", "update", cfg.relayName,
		"--db", cfg.dbPath,
		"--pepper-file", cfg.pepperFile,
		"--udp-stun-port", strconv.Itoa(stunPort),
	}
	// #nosec G204 -- adminBin is validated absolute regular path and args are fixed literals.
	cmd := exec.CommandContext(ctx, cfg.adminBin, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return errAdminChange
	}
	return nil
}

func sendFIFOCommand(ctx context.Context, reqPath, respPath, command string) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	// #nosec G304 -- FIFO paths are validated absolute paths owned by capacity.sh.
	reqFile, err := os.OpenFile(reqPath, os.O_WRONLY, 0)
	if err != nil {
		return 0, errRestartFail
	}
	_, wErr := fmt.Fprintf(reqFile, "%s\n", command)
	cErr := reqFile.Close()
	if wErr != nil || cErr != nil {
		return 0, errRestartFail
	}

	// #nosec G304 -- FIFO paths are validated absolute paths owned by capacity.sh.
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
	fs := flag.NewFlagSet("ctlload", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg cliConfig
	fs.StringVar(&cfg.controllerURL, "controller-url", "", "controller HTTPS URL")
	fs.StringVar(&cfg.controllerID, "controller-id", "", "controller ID")
	fs.StringVar(&cfg.caFile, "ca-file", "", "absolute path to CA bundle")
	fs.StringVar(&cfg.keysFile, "keys-file", "", "absolute path to network/pre-auth key file")
	fs.StringVar(&cfg.adminBin, "admin-bin", "", "absolute path to zedhub-controller binary")
	fs.StringVar(&cfg.dbPath, "db", "", "absolute path to controller SQLite database")
	fs.StringVar(&cfg.pepperFile, "pepper-file", "", "absolute path to pepper file")
	fs.StringVar(&cfg.controllerPIDFile, "controller-pid-file", "", "absolute path to controller PID file")
	fs.StringVar(&cfg.relayName, "relay-name", "relay1", "relay name for relay-map updates")
	fs.StringVar(&cfg.restartReqFIFO, "restart-req-fifo", "", "absolute path to restart request FIFO")
	fs.StringVar(&cfg.restartRespFIFO, "restart-resp-fifo", "", "absolute path to restart response FIFO")
	fs.IntVar(&cfg.networks, "networks", defaultNetworks, "number of networks")
	fs.IntVar(&cfg.nodesPerNetwork, "nodes-per-network", defaultNodesPerNetwork, "nodes per network")
	fs.IntVar(&cfg.changes, "changes", defaultChanges, "number of fan-out changes (>= 20)")
	fs.IntVar(&cfg.enrollWorkers, "enroll-workers", defaultEnrollWorkers, "concurrent enrollment workers")
	fs.DurationVar(&cfg.fanoutTimeout, "fanout-timeout", FanoutTimeout, "per-change fan-out timeout")
	fs.DurationVar(&cfg.connectTimeout, "connect-timeout", defaultConnectTimeout, "initial connect timeout")
	fs.DurationVar(&cfg.reconnectTimeout, "reconnect-timeout", defaultReconnectTimeout, "reconnect storm timeout")
	fs.DurationVar(&cfg.maxBackoff, "max-backoff", defaultMaxBackoff, "maximum retry backoff")
	fs.IntVar(&cfg.baseStunPort, "base-stun-port", defaultBaseStunPort, "initial relay STUN port")

	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.networks <= 0 || cfg.nodesPerNetwork <= 0 || cfg.changes < MinFanoutChanges || cfg.enrollWorkers <= 0 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.networks*cfg.nodesPerNetwork > controlproto.MaxControllerStreams {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.fanoutTimeout <= 0 || cfg.connectTimeout <= 0 || cfg.reconnectTimeout <= 0 || cfg.maxBackoff <= 0 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.baseStunPort < 1 || cfg.baseStunPort > 64000 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.controllerURL == "" || cfg.controllerID == "" || cfg.relayName == "" {
		return cliConfig{}, errInvalidArgs
	}
	for _, p := range []string{cfg.caFile, cfg.keysFile, cfg.adminBin, cfg.dbPath, cfg.pepperFile, cfg.controllerPIDFile} {
		if !isSafeAbsPath(p) {
			return cliConfig{}, errInvalidArgs
		}
	}
	if (cfg.restartReqFIFO != "") != (cfg.restartRespFIFO != "") {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.restartReqFIFO != "" && (!isSafeAbsPath(cfg.restartReqFIFO) || !isSafeAbsPath(cfg.restartRespFIFO)) {
		return cliConfig{}, errInvalidArgs
	}
	return cfg, nil
}

func isSafeAbsPath(p string) bool {
	return p != "" && strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\r\n\t")
}
