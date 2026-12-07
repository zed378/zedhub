// Command udpprobe measures synthetic lab UDP traffic only (P0-07).
package main

import (
	"bytes"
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
	"syscall"
	"time"
)

// P0-07: these are bounded tooling initial values, not PG-24 acceptance thresholds.
const (
	maxPacket    = 512
	pollInterval = 100 * time.Millisecond
)

type packet struct {
	Kind     string `json:"kind"`
	Tag      string `json:"tag"`
	Seq      int    `json:"seq"`
	Observed string `json:"observed,omitempty"`
}
type observation struct {
	Local    string `json:"local"`
	Target   string `json:"target"`
	Observed string `json:"observed,omitempty"`
	Tag      string `json:"tag"`
	Seq      int    `json:"seq"`
	Result   string `json:"result"`
}
type config struct {
	timeout     time.Duration
	tag, expect string
	count       int
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "udpprobe:", err)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string, out, diagnostics io.Writer) (err error) {
	// AB-21: flags and dependency errors may contain credentials or route names.
	defer func() {
		if err != nil {
			err = errors.New("probe operation failed")
		}
	}()
	f := flag.NewFlagSet("udpprobe", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	mode := f.String("mode", "probe", "echo or probe; synthetic lab traffic only")
	listen := "127.0.0.1:0"
	f.StringVar(&listen, "listen", listen, "numeric local IPv4:port; 0 chooses a port")
	f.StringVar(&listen, "local", listen, "alias for -listen")
	targets := ""
	f.StringVar(&targets, "targets", "", "comma-separated numeric IPv4:port targets (max 32)")
	f.StringVar(&targets, "target", "", "alias for -targets")
	cfg := config{}
	f.DurationVar(&cfg.timeout, "timeout", time.Second, "per-target initial timeout (PG-24 pending), at most 1m")
	f.StringVar(&cfg.tag, "tag", "synthetic", "synthetic tag, 1-64 ASCII letters/digits/._- only")
	f.StringVar(&cfg.expect, "expect", "reply", "probe assertion: reply or drop")
	f.IntVar(&cfg.count, "count", 1, "initial probe rounds per target, 1-1000 (PG-24 pending)")
	duration := f.Duration("duration", 30*time.Second, "echo initial lifetime, >0 and <=1h (PG-24 pending)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || (*mode != "echo" && *mode != "probe") || !validTag(cfg.tag) || (cfg.expect != "reply" && cfg.expect != "drop") || cfg.count < 1 || cfg.count > 1000 || cfg.timeout <= 0 || cfg.timeout > time.Minute || *duration <= 0 || *duration > time.Hour {
		return errors.New("invalid mode, tag, expectation, count, duration or timeout")
	}
	local, err := endpoint(listen, true)
	if err != nil {
		return fmt.Errorf("local endpoint: %w", err)
	}
	var remotes []*net.UDPAddr
	if targets != "" {
		parts := strings.Split(targets, ",")
		if len(parts) > 32 {
			return errors.New("too many targets")
		}
		for _, s := range parts {
			a, e := endpoint(s, false)
			if e != nil {
				return fmt.Errorf("target endpoint: %w", e)
			}
			remotes = append(remotes, a)
		}
	}
	if *mode == "probe" && len(remotes) == 0 {
		return errors.New("probe requires -targets")
	}
	c, err := net.ListenUDP("udp4", local)
	if err != nil {
		return fmt.Errorf("listen UDP: %w", err)
	}
	defer func() { _ = c.Close() }()
	if *mode == "probe" {
		return probe(ctx, c, remotes, cfg, out)
	}
	echoCtx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()
	// P0-07: priming establishes controlled NAT state using the same echo socket.
	for _, a := range remotes {
		if err := send(echoCtx, c, a, packet{Kind: "probe", Tag: cfg.tag, Seq: 1}, cfg.timeout); err != nil {
			return err
		}
	}
	if err := json.NewEncoder(out).Encode(struct {
		Event string `json:"event"`
		Local string `json:"local"`
	}{Event: "listening", Local: c.LocalAddr().String()}); err != nil {
		return fmt.Errorf("write readiness: %w", err)
	}
	return serve(echoCtx, c)
}
func endpoint(s string, local bool) (*net.UDPAddr, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil || !a.Addr().Is4() || a.Addr().IsMulticast() || a.Addr() == netip.MustParseAddr("255.255.255.255") || (!local && (a.Port() == 0 || a.Addr().IsUnspecified())) {
		return nil, errors.New("expected unicast numeric IPv4:port")
	}
	return net.UDPAddrFromAddrPort(a), nil
}
func validTag(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}
func decode(b []byte) (packet, error) {
	var p packet
	if len(b) > maxPacket {
		return p, errors.New("oversized synthetic packet")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, errors.New("invalid synthetic packet")
	}
	var extra any
	if d.Decode(&extra) != io.EOF || !validTag(p.Tag) || p.Seq < 1 || p.Seq > 32000 || (p.Kind != "probe" && p.Kind != "echo") {
		return p, errors.New("invalid synthetic fields")
	}
	if p.Kind == "echo" {
		if _, err := endpoint(p.Observed, false); err != nil {
			return p, errors.New("invalid reflected endpoint")
		}
	} else if p.Observed != "" {
		return p, errors.New("unexpected reflected endpoint")
	}
	return p, nil
}

func send(ctx context.Context, c *net.UDPConn, a *net.UDPAddr, p packet, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode packet: %w", err)
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := c.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("write deadline: %w", err)
	}
	if _, err := c.WriteToUDP(b, a); err != nil {
		return fmt.Errorf("write UDP: %w", err)
	}
	return nil
}
func serve(ctx context.Context, c *net.UDPConn) error {
	buf := make([]byte, maxPacket+1)
	for {
		if ctx.Err() != nil {
			return nil
		}
		if err := c.SetReadDeadline(time.Now().Add(pollInterval)); err != nil {
			return fmt.Errorf("read deadline: %w", err)
		}
		n, from, err := c.ReadFromUDP(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				continue
			}
			return fmt.Errorf("read UDP: %w", err)
		}
		p, err := decode(buf[:n])
		if err != nil || p.Kind != "probe" {
			continue
		}
		p.Kind = "echo"
		p.Observed = from.String()
		if err := send(ctx, c, from, p, pollInterval); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}
func probe(ctx context.Context, c *net.UDPConn, targets []*net.UDPAddr, cfg config, out io.Writer) error {
	seq := 0
	for round := 0; round < cfg.count; round++ {
		for _, target := range targets {
			seq++
			p := packet{Kind: "probe", Tag: cfg.tag, Seq: seq}
			if err := send(ctx, c, target, p, cfg.timeout); err != nil {
				return err
			}
			observed, err := receive(ctx, c, target, p, cfg.timeout)
			if err != nil {
				return err
			}
			result := "drop"
			if observed != "" {
				result = "reply"
			}
			r := observation{Local: c.LocalAddr().String(), Target: target.String(), Observed: observed, Tag: cfg.tag, Seq: seq, Result: result}
			if err := json.NewEncoder(out).Encode(r); err != nil {
				return fmt.Errorf("write evidence: %w", err)
			}
			if result != cfg.expect {
				return fmt.Errorf("UDP assertion failed: expected %s, observed %s", cfg.expect, result)
			}
		}
	}
	return nil
}
func receive(ctx context.Context, c *net.UDPConn, target *net.UDPAddr, want packet, timeout time.Duration) (string, error) {
	end := time.Now().Add(timeout)
	buf := make([]byte, maxPacket+1)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		remaining := time.Until(end)
		if remaining <= 0 {
			return "", nil
		}
		wait := min(remaining, pollInterval)
		if err := c.SetReadDeadline(time.Now().Add(wait)); err != nil {
			return "", fmt.Errorf("read deadline: %w", err)
		}
		n, from, err := c.ReadFromUDP(buf)
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				continue
			}
			return "", fmt.Errorf("read UDP: %w", err)
		}
		p, err := decode(buf[:n])
		// P0-07: unrelated, stale, malformed and wrong-source traffic cannot prove delivery.
		if err != nil || from.String() != target.String() || p.Kind != "echo" || p.Tag != want.Tag || p.Seq != want.Seq {
			continue
		}
		return p.Observed, nil
	}
}
