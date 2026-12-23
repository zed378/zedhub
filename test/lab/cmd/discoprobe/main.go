// Command discoprobe runs the agent's disco manager over a MuxBind for NAT-lab
// verification only (P2-02 section 21.3). Every key is synthetic and new.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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

	"github.com/zed378/zedhub/internal/agent/disco"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/wg"
	discowire "github.com/zed378/zedhub/internal/disco"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	labNetwork   = "11111111-1111-4111-8111-111111111111"
	labResponder = "22222222-2222-4222-8222-222222222222"
	labProber    = "33333333-3333-4333-8333-333333333333"

	maxDuration  = time.Minute
	pollInterval = 10 * time.Millisecond
	pingInterval = 250 * time.Millisecond
	replyWait    = 500 * time.Millisecond
	attackRounds = 400
	maxPacket    = 2048
)

var (
	errInvalidArgs = errors.New("invalid arguments")
	errFailed      = errors.New("probe failed")
)

type config struct {
	mode, keyOut, peerKey string
	localPort             uint16
	target                netip.AddrPort
	duration              time.Duration
}

type result struct {
	Mode         string      `json:"mode"`
	LocalPort    uint16      `json:"localPort"`
	Confirmed    int         `json:"confirmed"`
	Remote       string      `json:"remote,omitempty"`
	ObservedSelf string      `json:"observedSelf,omitempty"`
	Sent         int         `json:"sent"`
	ReplyBytes   int         `json:"replyBytes"`
	Stats        disco.Stats `json:"stats"`
	DroppedQueue uint64      `json:"droppedQueue"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		// AB-21: raw errors can contain addresses.
		fmt.Fprintln(os.Stderr, "discoprobe: failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	cfg, err := parseArgs(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.duration)
	defer cancel()
	var res result
	if cfg.mode == "attack" {
		res, err = attack(ctx, cfg)
	} else {
		res, err = serve(ctx, cfg)
	}
	if err != nil {
		return errFailed
	}
	data, err := json.Marshal(res)
	if err != nil {
		return errFailed
	}
	if _, err := out.Write(append(data, '\n')); err != nil {
		return errFailed
	}
	return nil
}

func parseArgs(args []string) (config, error) {
	f := flag.NewFlagSet("discoprobe", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var cfg config
	f.StringVar(&cfg.mode, "mode", "", "respond, probe or attack")
	f.StringVar(&cfg.keyOut, "key-out", "", "file for this node's new public key (respond, probe)")
	f.StringVar(&cfg.peerKey, "peer-key", "", "file with the peer's public key")
	port := f.Int("local-port", 0, "local UDP port")
	target := f.String("target", "", "numeric address:port of the responder (probe, attack)")
	f.DurationVar(&cfg.duration, "duration", 10*time.Second, "deadline, at most 1m")
	if f.Parse(args) != nil || f.NArg() != 0 || *port < 0 || *port > 65535 || cfg.duration <= 0 || cfg.duration > maxDuration || cfg.peerKey == "" {
		return config{}, errInvalidArgs
	}
	cfg.localPort = uint16(*port) // #nosec G115 -- range checked above
	switch cfg.mode {
	case "respond":
		if *target != "" || cfg.keyOut == "" {
			return config{}, errInvalidArgs
		}
		return cfg, nil
	case "probe":
		if cfg.keyOut == "" {
			return config{}, errInvalidArgs
		}
	case "attack":
	default:
		return config{}, errInvalidArgs
	}
	ap, err := netip.ParseAddrPort(*target)
	if err != nil || ap.Port() == 0 {
		return config{}, errInvalidArgs
	}
	cfg.target = ap
	return cfg, nil
}

// socket adapts one MuxBind to the interfaces of the disco manager.
type socket struct {
	*wg.MuxBind
	packets chan disco.Packet
}

func (s *socket) DiscoPackets() <-chan disco.Packet { return s.packets }

func (s *socket) pump(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-s.MuxBind.DiscoPackets():
			select {
			case s.packets <- disco.Packet{From: p.From, Data: p.Data}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func serve(ctx context.Context, cfg config) (result, error) {
	id, err := keys.Generate()
	if err != nil {
		return result{}, err
	}
	self, peer := labResponder, labProber
	if cfg.mode == "probe" {
		self, peer = labProber, labResponder
	}
	pub := id.PublicKeys().Disco
	if err := writeKey(cfg.keyOut, pub[:]); err != nil {
		return result{}, err
	}

	mux := wg.NewMuxBind(conn.NewDefaultBind())
	receivers, port, err := mux.Open(cfg.localPort)
	if err != nil {
		return result{}, err
	}
	sock := &socket{MuxBind: mux, packets: make(chan disco.Packet, 16)}
	manager, err := disco.New(sock, sock, id, nil, disco.WithLocalPort(mux.Port))
	if err != nil {
		_ = mux.Close()
		return result{}, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	var wgroup sync.WaitGroup
	for _, receive := range receivers {
		wgroup.Go(func() { drain(receive, mux.BatchSize()) })
	}
	wgroup.Go(func() { sock.pump(runCtx) })
	wgroup.Go(func() { _ = manager.Run(runCtx) })
	defer func() {
		cancel()
		_ = mux.Close()
		manager.Close()
		wgroup.Wait()
	}()

	peerPub, err := readKey(ctx, cfg.peerKey)
	if err != nil {
		return result{}, err
	}
	manager.SetPeers(labNetwork, self, []disco.Peer{{NodeID: peer, DiscoPublicKey: peerPub}})

	res := result{Mode: cfg.mode, LocalPort: port}
	if cfg.mode == "respond" {
		<-ctx.Done()
	} else {
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for res.Confirmed == 0 && ctx.Err() == nil {
			if manager.SendPing(ctx, peer, cfg.target) == nil {
				res.Sent++
			}
			select {
			case c := <-manager.Confirmations():
				res.Confirmed++
				res.Remote, res.ObservedSelf = c.Remote.String(), c.ObservedSelf.String()
			case <-ticker.C:
			case <-ctx.Done():
			}
		}
	}
	res.Stats, res.DroppedQueue = manager.Stats(), mux.DroppedDisco()
	return res, nil
}

func drain(receive conn.ReceiveFunc, batch int) {
	bufs, sizes, eps := make([][]byte, batch), make([]int, batch), make([]conn.Endpoint, batch)
	for i := range bufs {
		bufs[i] = make([]byte, maxPacket)
	}
	for {
		if _, err := receive(bufs, sizes, eps); errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			time.Sleep(pollInterval)
		}
	}
}

// attack sends packets that no key holder made and counts every byte that comes
// back. The expected number is zero (AB-06, AB-07).
func attack(ctx context.Context, cfg config) (result, error) {
	peerPub, err := readKey(ctx, cfg.peerKey)
	if err != nil {
		return result{}, err
	}
	sock, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(cfg.localPort)})
	if err != nil {
		return result{}, err
	}
	defer func() { _ = sock.Close() }()
	local, ok := sock.LocalAddr().(*net.UDPAddr)
	if !ok {
		return result{}, errFailed
	}
	res := result{Mode: cfg.mode, LocalPort: local.AddrPort().Port()}
	for range attackRounds {
		if ctx.Err() != nil {
			break
		}
		packets, err := forgeries(peerPub)
		if err != nil {
			return result{}, err
		}
		for _, p := range packets {
			if _, err := sock.WriteToUDPAddrPort(p, cfg.target); err == nil {
				res.Sent++
			}
		}
		time.Sleep(time.Millisecond)
	}
	if err := sock.SetReadDeadline(time.Now().Add(replyWait)); err != nil {
		return result{}, err
	}
	buf := make([]byte, maxPacket)
	for {
		n, _, err := sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			return res, nil
		}
		res.ReplyBytes += n
	}
}

// forgeries returns a ping that names an authorized sender but has a random body, one
// with an unknown key, a truncated one, an oversized one and one of another
// version.
func forgeries(peerPub [discowire.PublicKeyBytes]byte) ([][]byte, error) {
	random := func() ([]byte, error) {
		p := make([]byte, discowire.WireBytes)
		if _, err := rand.Read(p); err != nil {
			return nil, err
		}
		copy(p, discowire.Magic[:])
		p[discowire.MagicBytes], p[discowire.MagicBytes+1] = 1, 0
		return p, nil
	}
	known, err := random()
	if err != nil {
		return nil, err
	}
	copy(known[discowire.MagicBytes+2:], peerPub[:])
	unknown, err := random()
	if err != nil {
		return nil, err
	}
	version := append([]byte(nil), known...)
	version[discowire.MagicBytes] = 2
	return [][]byte{known, unknown, known[:len(known)-1], append(append([]byte(nil), known...), 0), version}, nil
}

func writeKey(path string, pub []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(pub)), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readKey waits for the peer process to write its key.
func readKey(ctx context.Context, path string) ([discowire.PublicKeyBytes]byte, error) {
	for {
		data, err := os.ReadFile(path) // #nosec G304 -- lab operator's own path
		if err == nil {
			raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
			if err != nil || discowire.ValidatePublicKey(raw) != nil {
				return [discowire.PublicKeyBytes]byte{}, errFailed
			}
			return [discowire.PublicKeyBytes]byte(raw), nil
		}
		select {
		case <-ctx.Done():
			return [discowire.PublicKeyBytes]byte{}, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}
