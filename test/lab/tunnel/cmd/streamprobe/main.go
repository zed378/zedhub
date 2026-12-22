// streamprobe observes one authenticated connection without opening a dataplane
// or retrying a failed stream (P1-14, ADR-085). It is not an overlay test.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

var errProbe = errors.New("stream observation failed")

// observation records transport continuity only; it grants no packet authority.
// Client calls it synchronously; its fields are read only after the stream joins.
type observation struct {
	network, node        string
	first                time.Time
	epoch, seq, revision uint64
	count                uint64
	signalFailed         bool
	// signal receives one fixed word per accepted netmap so an operator can
	// tell snapshot and update receipt apart (P1-14). It carries no content.
	signal  io.Writer
	onFirst func()
}

// maxSignals bounds the signal file (initial value).
const maxSignals = 64

func (*observation) BuildSubscribeRequest(_ context.Context, v controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	req := &controlv1.SubscribeNetmapRequest{ProtocolMajor: v.Major, ProtocolMinor: v.Minor, AcceptsKeepalive: true}
	if err := controlproto.ValidateSubscribeNetmapRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

func (o *observation) HandleNetmap(_ context.Context, e *controlv1.NetmapEnvelope) error {
	if e == nil || e.GetNetworkId() != o.network || e.GetRecipientNodeId() != o.node || e.GetSeq() == 0 || e.GetHistoryEpoch() == 0 {
		return errProbe
	}
	if o.count == 0 {
		if e.GetSnapshot() == nil {
			return errProbe
		}
	} else if e.GetHistoryEpoch() != o.epoch || e.GetSeq() <= o.seq || e.GetPolicyRevision() < o.revision {
		return errProbe
	}
	if o.signal != nil && o.count < maxSignals {
		word := "update\n"
		if o.count == 0 {
			word = "snapshot\n"
		}
		if n, err := io.WriteString(o.signal, word); err != nil || n != len(word) {
			o.signalFailed = true
			return errProbe
		}
	}
	o.epoch, o.seq, o.revision = e.GetHistoryEpoch(), e.GetSeq(), e.GetPolicyRevision()
	o.count++
	// P1-14: the complete observation window starts only once the snapshot is
	// counted and its receipt signal has been delivered successfully.
	if o.count == 1 {
		o.first = time.Now()
		if o.onFirst != nil {
			o.onFirst()
		}
	}
	return nil
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("streamprobe", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // AB-21: never echo arbitrary flag values or paths.
	path := fs.String("config", "", "existing test agent configuration")
	duration := fs.Duration("duration", 0, "operator-selected observation duration")
	signalPath := fs.String("signal-file", "", "optional new file that receives one fixed word per accepted netmap")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *path == "" || *duration < time.Second || *duration > 24*time.Hour {
		return errProbe
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return errProbe
	}
	lock, err := agentlock.Acquire(cfg.StateDir)
	if err != nil {
		return errProbe
	}
	defer func() { _ = lock.Release() }()
	// ADR-038/111: refuse absent identity material before LoadOrCreate; holding
	// the lifetime lock excludes the daemon. Never copy keys to the controller.
	for _, name := range []string{"machine.key", "node.key", "disco.key", "identity.json"} {
		info, statErr := os.Lstat(filepath.Join(cfg.StateDir, name))
		if statErr != nil || !info.Mode().IsRegular() {
			return errProbe
		}
	}
	store, err := identity.OpenFileStore(cfg.StateDir)
	if err != nil {
		return errProbe
	}
	record, err := store.Load(ctx, cfg.ControllerID)
	if err != nil {
		return errProbe
	}
	// ADR-113: a diagnostic must never sign to a different stored origin.
	origin, err := storedOrigin(cfg.ControllerURL, record.ControllerURL)
	if err != nil {
		return errProbe
	}
	id, err := keys.LoadOrCreate(cfg.StateDir)
	if err != nil {
		return errProbe
	}
	auth, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{
		Identity: id, ControllerID: cfg.ControllerID, NetworkID: record.NetworkID, NodeID: record.NodeID,
	})
	if err != nil {
		return errProbe
	}
	roots, err := cfg.RootCAs()
	if err != nil {
		return errProbe
	}
	proxy, err := cfg.LoadProxy()
	if err != nil {
		return errProbe
	}
	o := &observation{network: record.NetworkID, node: record.NodeID}
	if *signalPath != "" {
		// O_EXCL and 0600: never follow or reuse an existing path.
		f, openErr := os.OpenFile(*signalPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			return errProbe
		}
		defer func() { _ = f.Close() }()
		o.signal = f
	}
	client, err := control.NewClient(control.ClientConfig{ControllerURL: origin, RootCAs: roots, Proxy: proxy, Authenticator: auth, NetmapHandler: o})
	if err != nil {
		return errProbe
	}
	// ADR-046 bounds authentication separately. Extra time permits a full
	// requested observation after the first snapshot, not just after dial.
	return observeStream(ctx, *duration, *duration+controlproto.AuthHandshakeDeadline+time.Second, o, client.DialAndRunOnce)
}

// storedOrigin applies the agent's own rule, so "https://name" in the
// configuration matches the stored "https://name:443" (ADR-113).
func storedOrigin(configured, stored string) (string, error) {
	if stored == "" {
		return "", errProbe
	}
	return enrollflow.ResolveControllerURL(configured, stored, "")
}

func observeStream(ctx context.Context, duration, startupTimeout time.Duration, o *observation, connect func(context.Context) error) error {
	bounded, cancel := context.WithCancelCause(ctx)
	defer cancel(context.Canceled)
	// P1-14: bound startup separately, then observe a full window from the first
	// accepted snapshot. A slow healthy handshake cannot consume that window.
	timer := time.AfterFunc(startupTimeout, func() { cancel(context.DeadlineExceeded) })
	defer timer.Stop()
	var windowStarted bool
	o.onFirst = func() { windowStarted = timer.Reset(duration) }
	err := connect(bounded)
	if !windowStarted || ctx.Err() != nil || !errors.Is(context.Cause(bounded), context.DeadlineExceeded) || err == nil || o.signalFailed || o.count == 0 || o.first.IsZero() || time.Since(o.first) < duration {
		return errProbe
	}
	return nil
}

func main() {
	if runtime.GOOS != "linux" {
		_, _ = fmt.Fprintln(os.Stderr, "streamprobe: unsupported platform; Linux required")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx, os.Args[1:]) != nil {
		_, _ = fmt.Fprintln(os.Stderr, "streamprobe: failed")
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, "streamprobe: one authenticated stream observed for requested duration; no reconnect")
}
