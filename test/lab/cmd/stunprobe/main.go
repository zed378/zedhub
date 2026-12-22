// Command stunprobe runs one STUN discovery cycle over a MuxBind-wrapped
// wireguard-go bind for NAT-lab verification only (P2-01, Q-P201-1).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/agent/wg"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	defaultTimeout    = 10 * time.Second
	maxTimeout        = time.Minute
	pollInterval      = 10 * time.Millisecond
	receivePacketSize = 2048
	stunChannelSize   = 16
	drainErrorBackoff = 10 * time.Millisecond
)

var (
	errInvalidArgs = errors.New("invalid arguments")
	errProbeFailed = errors.New("probe failed")
	broadcastV4    = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

type config struct {
	localPort uint16
	servers   []netip.AddrPort
	timeout   time.Duration
}

type observation struct {
	Server string `json:"server"`
	Mapped string `json:"mapped"`
}

type result struct {
	LocalPort    uint16        `json:"localPort"`
	Observations []observation `json:"observations"`
	Answered     int           `json:"answered"`
	TimedOut     int           `json:"timedOut"`
	SendErrors   int           `json:"sendErrors"`
	Rejected     uint64        `json:"rejected"`
	Mapping      string        `json:"mapping"`
}

type probeOptions struct {
	allowLoopbackMapped bool
}

type probeOption func(*probeOptions)

// withAllowLoopbackMappedForTest is kept unexported so the production binary
// never accepts loopback XOR-MAPPED-ADDRESS values (P2-01 section 13).
func withAllowLoopbackMappedForTest() probeOption {
	return func(o *probeOptions) {
		o.allowLoopbackMapped = true
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		// AB-21: never echo raw errors, flags, or addresses.
		fmt.Fprintln(os.Stderr, "stunprobe: failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	cfg, err := parseArgs(args)
	if err != nil {
		return errInvalidArgs
	}
	res, err := probe(ctx, cfg)
	if err != nil {
		return errProbeFailed
	}
	if err := writeResult(out, res); err != nil {
		return errProbeFailed
	}
	return nil
}

func parseArgs(args []string) (config, error) {
	f := flag.NewFlagSet("stunprobe", flag.ContinueOnError)
	// AB-21: discard flag parser output so invalid names/values cannot leak.
	f.SetOutput(io.Discard)
	localPort := f.Int("local-port", 0, "local UDP port (0..65535)")
	serversRaw := f.String("servers", "", "one or two distinct comma-separated numeric IPv4:port targets")
	timeout := f.Duration("timeout", defaultTimeout, "total probe deadline (>0 and <=1m)")
	if err := f.Parse(args); err != nil {
		return config{}, errInvalidArgs
	}
	if f.NArg() != 0 || *localPort < 0 || *localPort > 65535 || *timeout <= 0 || *timeout > maxTimeout {
		return config{}, errInvalidArgs
	}
	servers, err := parseServers(*serversRaw)
	if err != nil {
		return config{}, errInvalidArgs
	}
	return config{
		localPort: uint16(*localPort), // #nosec G115 -- range checked above
		servers:   servers,
		timeout:   *timeout,
	}, nil
}

func parseServers(raw string) ([]netip.AddrPort, error) {
	if raw == "" {
		return nil, errInvalidArgs
	}
	parts := strings.Split(raw, ",")
	if len(parts) < 1 || len(parts) > 2 {
		return nil, errInvalidArgs
	}
	out := make([]netip.AddrPort, 0, len(parts))
	for _, s := range parts {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || !ap.IsValid() || ap.Port() == 0 {
			return nil, errInvalidArgs
		}
		a := ap.Addr()
		if !a.Is4() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a == broadcastV4 {
			return nil, errInvalidArgs
		}
		for _, prev := range out {
			if prev == ap {
				return nil, errInvalidArgs
			}
		}
		out = append(out, ap)
	}
	return out, nil
}

func writeResult(out io.Writer, res result) error {
	data, err := json.Marshal(res)
	if err != nil {
		return errProbeFailed
	}
	data = append(data, '\n')
	if n, err := out.Write(data); err != nil || n != len(data) {
		return errProbeFailed
	}
	return nil
}

type staticSource struct {
	servers []netip.AddrPort
}

func (s staticSource) STUNServers() []netip.AddrPort {
	out := make([]netip.AddrPort, len(s.servers))
	copy(out, s.servers)
	return out
}

type muxTransport struct {
	mux     *wg.MuxBind
	packets chan stunclient.Packet
}

func newMuxTransport(mux *wg.MuxBind) *muxTransport {
	return &muxTransport{
		mux:     mux,
		packets: make(chan stunclient.Packet, stunChannelSize),
	}
}

func (t *muxTransport) SendSTUN(dst netip.AddrPort, packet []byte) error {
	return t.mux.SendSTUN(dst, packet)
}

func (t *muxTransport) STUNPackets() <-chan stunclient.Packet {
	return t.packets
}

func (t *muxTransport) pump(ctx context.Context) {
	in := t.mux.STUNPackets()
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-in:
			if !ok {
				return
			}
			select {
			case <-ctx.Done():
				return
			case t.packets <- stunclient.Packet{From: pkt.From, Data: pkt.Data}:
			}
		}
	}
}

type mapObserver struct {
	mu      sync.Mutex
	answers map[netip.AddrPort]netip.AddrPort
}

func newMapObserver() *mapObserver {
	return &mapObserver{answers: make(map[netip.AddrPort]netip.AddrPort, 2)}
}

func (o *mapObserver) ObserveReflexive(addr, server netip.AddrPort) {
	o.mu.Lock()
	o.answers[server] = addr
	o.mu.Unlock()
}

func (o *mapObserver) ordered(servers []netip.AddrPort) []observation {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]observation, 0, len(servers))
	for _, srv := range servers {
		if mapped, ok := o.answers[srv]; ok {
			out = append(out, observation{
				Server: srv.String(),
				Mapped: mapped.String(),
			})
		}
	}
	return out
}

func drainReceive(ctx context.Context, fn conn.ReceiveFunc, batchSize int) {
	if batchSize <= 0 {
		batchSize = 1
	}
	bufs := make([][]byte, batchSize)
	for i := range bufs {
		bufs[i] = make([]byte, receivePacketSize)
	}
	sizes := make([]int, batchSize)
	eps := make([]conn.Endpoint, batchSize)
	for {
		if _, err := fn(bufs, sizes, eps); err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			// Back off briefly on transient socket errors (for example ICMP port
			// unreachable on Windows loopback) without exiting the drain loop.
			timer := time.NewTimer(drainErrorBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
}

func probe(ctx context.Context, cfg config, opts ...probeOption) (result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(cfg.servers) < 1 || len(cfg.servers) > 2 || cfg.timeout <= 0 || cfg.timeout > maxTimeout {
		return result{}, errInvalidArgs
	}
	var po probeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&po)
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	mux := wg.NewMuxBind(conn.NewDefaultBind())
	fns, actualPort, err := mux.Open(cfg.localPort)
	if err != nil {
		cancel()
		return result{}, errProbeFailed
	}
	if len(fns) == 0 {
		_ = mux.Close()
		cancel()
		return result{}, errProbeFailed
	}

	tr := newMuxTransport(mux)
	obs := newMapObserver()
	clientOpts := []stunclient.Option{stunclient.WithObserver(obs)}
	if po.allowLoopbackMapped {
		clientOpts = append(clientOpts, stunclient.WithAllowLoopbackMappedForTest())
	}
	client, err := stunclient.New(tr, staticSource{servers: cfg.servers}, clientOpts...)
	if err != nil {
		_ = mux.Close()
		cancel()
		return result{}, errProbeFailed
	}

	var workers sync.WaitGroup
	batchSize := mux.BatchSize()
	for _, fn := range fns {
		workers.Add(1)
		go func(rf conn.ReceiveFunc) {
			defer workers.Done()
			drainReceive(runCtx, rf, batchSize)
		}(fn)
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		tr.pump(runCtx)
	}()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		_ = client.Run(runCtx)
	}()

	// Stop client/pump and close MuxBind to unblock ReceiveFuncs, then join
	// every goroutine before returning so no socket or goroutine leaks.
	defer func() {
		cancel()
		_ = mux.Close()
		<-clientDone
		workers.Wait()
	}()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		snap := client.Snapshot()
		if snap.Cycles >= 1 {
			return result{
				LocalPort:    actualPort,
				Observations: obs.ordered(cfg.servers),
				Answered:     snap.LastCycle.Answered,
				TimedOut:     snap.LastCycle.TimedOut,
				SendErrors:   snap.LastCycle.SendErrors,
				Rejected:     snap.TotalRejected,
				Mapping:      string(snap.IPv4),
			}, nil
		}
		select {
		case <-clientDone:
			// Re-check snapshot once in case the cycle completed right as runCtx ended.
			snap = client.Snapshot()
			if snap.Cycles >= 1 {
				return result{
					LocalPort:    actualPort,
					Observations: obs.ordered(cfg.servers),
					Answered:     snap.LastCycle.Answered,
					TimedOut:     snap.LastCycle.TimedOut,
					SendErrors:   snap.LastCycle.SendErrors,
					Rejected:     snap.TotalRejected,
					Mapping:      string(snap.IPv4),
				}, nil
			}
			return result{}, errProbeFailed
		case <-runCtx.Done():
			return result{}, errProbeFailed
		case <-ticker.C:
		}
	}
}
