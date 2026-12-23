// Command candidatepub connects to zedhub-controller as an already-enrolled
// member whose daemon is stopped, publishes one candidate list from stdin,
// prints only the accepted count, and stays connected for a fixed duration
// (P2-03 section 21.2, AB-07, AB-21).
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	defaultDuration = 15 * time.Second
	maxDuration     = 2 * time.Minute
	readyTimeout    = 15 * time.Second
	publishTimeout  = 10 * time.Second
	maxStdinBytes   = 4 << 10
)

var (
	errInvalidArgs = errors.New("candidatepub: invalid arguments")
	errFailed      = errors.New("candidatepub: failed")
)

type cliConfig struct {
	configPath string
	duration   time.Duration
}

type publisher interface {
	Publish(ctx context.Context, candidates []*controlv1.PublishedCandidate) (int, error)
	Wait(ctx context.Context, d time.Duration) error
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		// AB-21: fixed message only; raw errors may carry addresses, IDs, or keys.
		msg := "candidatepub: failed"
		var ended *streamEndedError
		if errors.As(err, &ended) {
			msg += ": " + ended.Error()
		}
		_, _ = fmt.Fprintln(os.Stderr, msg)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	cli, err := parseArgs(args)
	if err != nil {
		return err
	}
	candidates, err := parseCandidates(in)
	if err != nil {
		return errInvalidArgs
	}
	cfg, err := config.Load(cli.configPath)
	if err != nil {
		return errFailed
	}
	roots, err := cfg.RootCAs()
	if err != nil {
		return errFailed
	}
	proxy, err := cfg.LoadProxy()
	if err != nil {
		return errFailed
	}
	ids, err := identity.OpenFileStore(cfg.StateDir)
	if err != nil {
		return errFailed
	}
	rec, err := ids.Load(ctx, cfg.ControllerID)
	if err != nil || rec == nil {
		return errFailed
	}
	origin, err := enrollflow.ResolveControllerURL(cfg.ControllerURL, rec.ControllerURL, "")
	if err != nil {
		return errFailed
	}
	// Refuse missing keys before LoadOrCreate so a wrong directory never creates a new identity.
	if !hasExistingKeys(cfg.StateDir) {
		return errFailed
	}
	keyID, err := keys.LoadOrCreate(cfg.StateDir)
	if err != nil {
		return errFailed
	}
	auth, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{
		Identity:     keyID,
		ControllerID: cfg.ControllerID,
		NetworkID:    rec.NetworkID,
		NodeID:       rec.NodeID,
	})
	if err != nil {
		return errFailed
	}

	readyCh := make(chan bool, 2)
	client, err := control.NewClient(control.ClientConfig{
		ControllerURL: origin,
		RootCAs:       roots,
		Proxy:         proxy,
		Authenticator: auth,
		NetmapHandler: &noopNetmapHandler{},
		// Without it a hint from a peer that probes this node ends the stream.
		Disco: &control.DiscoConfig{PublicKey: keyID.PublicKeys().Disco},
		Paths: &control.PathsConfig{
			OnStream: func(ready bool) {
				select {
				case readyCh <- ready:
				default:
				}
			},
		},
	})
	if err != nil {
		return errFailed
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	stream := &streamResult{done: make(chan struct{})}
	go func() {
		defer close(stream.done)
		stream.err = client.DialAndRunOnce(streamCtx)
	}()
	defer func() {
		cancelStream()
		<-stream.done
	}()

	pub := &controlPublisher{
		client:  client,
		readyCh: readyCh,
		stream:  stream,
	}
	return publishAndWait(ctx, candidates, out, cli.duration, pub)
}

func runWithPublisher(ctx context.Context, in io.Reader, out io.Writer, duration time.Duration, pub publisher) error {
	if duration <= 0 || duration > maxDuration || pub == nil {
		return errInvalidArgs
	}
	candidates, err := parseCandidates(in)
	if err != nil {
		return errInvalidArgs
	}
	return publishAndWait(ctx, candidates, out, duration, pub)
}

func publishAndWait(ctx context.Context, candidates []*controlv1.PublishedCandidate, out io.Writer, duration time.Duration, pub publisher) error {
	pubCtx, cancelPub := context.WithTimeout(ctx, readyTimeout+publishTimeout)
	accepted, err := pub.Publish(pubCtx, candidates)
	cancelPub()
	if err != nil || accepted < 0 || accepted > len(candidates) || accepted > controlproto.MaxCandidatesPerPeer {
		return errFailed
	}
	if _, err := fmt.Fprintf(out, "%d\n", accepted); err != nil {
		return errFailed
	}
	if err := pub.Wait(ctx, duration); err != nil && !errors.Is(err, context.Canceled) {
		var ended *streamEndedError
		if errors.As(err, &ended) {
			return ended
		}
		return errFailed
	}
	return nil
}

func parseArgs(args []string) (cliConfig, error) {
	f := flag.NewFlagSet("candidatepub", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var cfg cliConfig
	f.StringVar(&cfg.configPath, "config", "", "absolute path to zedhubd config JSON")
	f.DurationVar(&cfg.duration, "duration", defaultDuration, "time to stay connected after publish (max 2m)")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.configPath == "" || !strings.HasPrefix(cfg.configPath, "/") || strings.ContainsAny(cfg.configPath, "\r\n\t") {
		return cliConfig{}, errInvalidArgs
	}
	if cfg.duration <= 0 || cfg.duration > maxDuration {
		return cliConfig{}, errInvalidArgs
	}
	return cfg, nil
}

func parseCandidates(in io.Reader) ([]*controlv1.PublishedCandidate, error) {
	if in == nil {
		return nil, errInvalidArgs
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxStdinBytes+1))
	if err != nil || len(raw) > maxStdinBytes {
		return nil, errInvalidArgs
	}
	candidates := make([]*controlv1.PublishedCandidate, 0, controlproto.MaxCandidatesPerPeer)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(candidates) >= controlproto.MaxCandidatesPerPeer {
			return nil, errInvalidArgs
		}
		candidates = append(candidates, &controlv1.PublishedCandidate{
			Class:    controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE,
			AddrPort: line,
		})
	}
	if scanner.Err() != nil {
		return nil, errInvalidArgs
	}
	req := &controlv1.PublishCandidatesRequest{Candidates: candidates}
	// Syntax-only validation allows forbidden ranges through to the controller (AB-07).
	if controlproto.ValidatePublishCandidatesRequest(req) != nil {
		return nil, errInvalidArgs
	}
	return candidates, nil
}

func hasExistingKeys(dir string) bool {
	for _, name := range []string{"machine.key", "node.key", "disco.key"} {
		st, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !st.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// streamEndedError carries a fixed category, never the raw error (AB-21).
type streamEndedError struct{ category string }

func (e *streamEndedError) Error() string { return "stream ended: " + e.category }

type controlPublisher struct {
	client  *control.Client
	readyCh <-chan bool
	stream  *streamResult
}

// streamResult has several readers; err is valid once done is closed.
type streamResult struct {
	done chan struct{}
	err  error
}

func (p *controlPublisher) Publish(ctx context.Context, candidates []*controlv1.PublishedCandidate) (int, error) {
	waitCtx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	for {
		select {
		case ready := <-p.readyCh:
			if !ready {
				return 0, errFailed
			}
			callCtx, cancelCall := context.WithTimeout(ctx, publishTimeout)
			accepted, err := p.client.PublishCandidates(callCtx, candidates)
			cancelCall()
			if err != nil {
				return 0, errFailed
			}
			return accepted, nil
		case <-p.stream.done:
			return 0, errFailed
		case <-waitCtx.Done():
			return 0, errFailed
		}
	}
}

func (p *controlPublisher) Wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-p.stream.done:
		return &streamEndedError{category: control.AttemptCategory(p.stream.err)}
	case <-ctx.Done():
		return ctx.Err()
	}
}

type noopNetmapHandler struct {
	mu    sync.Mutex
	epoch uint64
	seq   uint64
}

func (h *noopNetmapHandler) BuildSubscribeRequest(_ context.Context, ver controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	h.mu.Lock()
	epoch, seq := h.epoch, h.seq
	h.mu.Unlock()
	return &controlv1.SubscribeNetmapRequest{
		ProtocolMajor:    ver.Major,
		ProtocolMinor:    ver.Minor,
		LastHistoryEpoch: epoch,
		LastSeq:          seq,
	}, nil
}

func (h *noopNetmapHandler) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	if env == nil {
		return errFailed
	}
	h.mu.Lock()
	h.epoch = env.GetHistoryEpoch()
	h.seq = env.GetSeq()
	h.mu.Unlock()
	return nil
}
