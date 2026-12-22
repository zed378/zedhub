package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
)

type Caller interface {
	Call(context.Context, string, string, any) (json.RawMessage, error)
}
type Runner struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Version        string
	Caller         Caller
}

type command struct {
	method, socket, controller, keyFile, target string
	family                                      string
	network                                     string
	timeout, probeTimeout                       time.Duration
	json, keyStdin, ipv4, ipv6                  bool
	count                                       int
	abandonPending                              bool
}

type pingPayload struct {
	Target    string `json:"target"`
	Count     int    `json:"count"`
	TimeoutMS int64  `json:"timeout_ms"`
	Family    string `json:"family"`
}

const usage = "Usage of zedhub:\n  zedhub [--socket path] [--timeout duration] [--json] up|down|status|ping <node-id|overlay-address>\n  up: --network uuid (first enrollment) --controller domain|https-url --preauth-key-file path | --preauth-key-stdin\n      --abandon-pending discards a failed pending enrollment before joining with the supplied key\n  ping: --ipv4 (default) | --ipv6 --count 1..20 --probe-timeout 100ms..10s\n  --version, -version   print version and exit\n  --help, -h           print usage\n"

func parseCommand(args []string) (command, error) {
	c := command{socket: localclient.DefaultSocket, count: 4, probeTimeout: 2 * time.Second, family: "ipv4"}
	var remaining []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			remaining = append(remaining, arg)
			continue
		}
		name, value, has := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		if name == "preauth-key" {
			return c, errors.New("use --preauth-key-file or --preauth-key-stdin; raw pre-auth key flags are forbidden")
		}
		switch name {
		case "json", "preauth-key-stdin", "ipv4", "ipv6", "abandon-pending":
			if !has {
				value = "true"
			}
		case "socket", "timeout", "controller", "network", "preauth-key-file", "count", "probe-timeout":
			if !has {
				if i+1 >= len(args) {
					return c, ErrInvalidFlag
				}
				i++
				value = args[i]
			}
		default:
			return c, errors.New("flag provided but not defined; use --help")
		}
		remaining = append(remaining, "--"+name+"="+value)
	}
	// Parse each option independently so global and method flags may follow a target (P1-12).
	var options, positionals []string
	for _, s := range remaining {
		if strings.HasPrefix(s, "--") {
			options = append(options, s)
		} else {
			positionals = append(positionals, s)
		}
	}
	if len(positionals) == 0 {
		return c, ErrInvalidFlag
	}
	c.method = positionals[0]
	if c.method == "netcheck" {
		return c, errors.New("netcheck is not available in Phase 1 (scheduled for Phase 2)")
	}
	switch c.method {
	case "up", "down", "status", "ping":
	default:
		return c, ErrInvalidFlag
	}
	fs := flag.NewFlagSet("zedhub", flag.ContinueOnError)
	fs.StringVar(&c.socket, "socket", c.socket, "")
	fs.DurationVar(&c.timeout, "timeout", 0, "")
	fs.BoolVar(&c.json, "json", false, "")
	if c.method == "up" {
		fs.StringVar(&c.controller, "controller", "", "")
		fs.StringVar(&c.network, "network", "", "")
		fs.StringVar(&c.keyFile, "preauth-key-file", "", "")
		fs.BoolVar(&c.keyStdin, "preauth-key-stdin", false, "")
		fs.BoolVar(&c.abandonPending, "abandon-pending", false, "")
	}
	if c.method == "ping" {
		fs.IntVar(&c.count, "count", 4, "")
		fs.DurationVar(&c.probeTimeout, "probe-timeout", 2*time.Second, "")
		fs.BoolVar(&c.ipv4, "ipv4", false, "")
		fs.BoolVar(&c.ipv6, "ipv6", false, "")
	}
	if err := ParseFlagsQuietly(fs, options); err != nil {
		return c, err
	}
	// ADR-107: omission uses enrolled identity; an explicit value must be canonical.
	invalidNetwork := false
	controllerSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "network" && controlproto.ValidateCanonicalUUID(c.network) != nil {
			invalidNetwork = true
		}
		if f.Name == "controller" {
			controllerSet = true
		}
	})
	if invalidNetwork {
		return c, ErrInvalidFlag
	}
	if c.socket == "" || len(c.socket) > 4096 || c.keyFile != "" && c.keyStdin {
		return c, ErrInvalidFlag
	}
	if c.abandonPending && c.keyFile == "" && !c.keyStdin {
		return c, errors.New("--abandon-pending requires --preauth-key-file or --preauth-key-stdin")
	}
	if c.timeout == 0 {
		explicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "timeout" {
				explicit = true
			}
		})
		if explicit {
			return c, ErrInvalidFlag
		}
		c.timeout = 10 * time.Second
		if c.method == "down" {
			// ADR-151: covers both 10 s stop budgets of ADR-145 plus a margin, initial value.
			c.timeout = 25 * time.Second
		}
		if c.method == "up" {
			c.timeout = 60 * time.Second // ADR-110 operation deadline, initial value.
		}
		if c.method == "ping" {
			c.timeout = 60 * time.Second
		}
	}
	if c.timeout <= 0 || c.timeout > 60*time.Second {
		return c, ErrInvalidFlag
	}
	if controllerSet {
		var err error
		c.controller, err = normalizeController(c.controller)
		if err != nil {
			return c, ErrInvalidFlag
		}
	}
	if c.method == "ping" {
		if len(positionals) != 2 || utf8.RuneCountInString(positionals[1]) < 1 || utf8.RuneCountInString(positionals[1]) > 256 || len(positionals[1]) > 256 || c.count < 1 || c.count > 20 || c.probeTimeout < 100*time.Millisecond || c.probeTimeout > 10*time.Second || c.probeTimeout%time.Millisecond != 0 {
			return c, ErrInvalidFlag
		}
		c.target = positionals[1]
		if c.ipv4 || c.ipv6 {
			if c.ipv4 && c.ipv6 {
				return c, ErrInvalidFlag
			}
			if c.ipv6 {
				c.family = "ipv6"
			}
		}
	} else if len(positionals) != 1 {
		return c, ErrInvalidFlag
	}
	return c, nil
}

// Run executes only the local daemon protocol; networking authority stays in zedhubd (AB-20).
func (r Runner) Run(ctx context.Context, args []string) int {
	if r.Stdout == nil {
		r.Stdout = io.Discard
	}
	if r.Stderr == nil {
		r.Stderr = io.Discard
	}
	if r.Stdin == nil {
		r.Stdin = strings.NewReader("")
	}
	if len(args) == 0 {
		return r.output(usage)
	}
	if len(args) == 1 {
		switch args[0] {
		case "--help", "-h", "-help":
			return r.output(usage)
		case "--version", "-version":
			v := r.Version
			if v == "" {
				v = "dev"
			}
			return r.output("zedhub " + diag.Redact(v) + "\n")
		}
	}
	c, err := parseCommand(args)
	if err != nil {
		return r.failure(c.method, 2, err.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var payload any = struct{}{}
	if c.method == "up" {
		p := &UpPayload{ControllerURL: c.controller, NetworkID: c.network, AbandonPending: c.abandonPending}
		defer p.Wipe()
		if c.keyFile != "" {
			p.PreauthKey, err = readSecretFile(c.keyFile)
		} else if c.keyStdin {
			p.PreauthKey, err = readStdin(ctx, r.Stdin)
		}
		if err != nil {
			if ctx.Err() != nil {
				return r.failure(c.method, 7, "operation timed out or was cancelled")
			}
			return r.failure(c.method, 2, errSecretInput.Error())
		}
		payload = p
	}
	if c.method == "ping" {
		payload = pingPayload{Target: c.target, Count: c.count, TimeoutMS: int64(c.probeTimeout / time.Millisecond), Family: c.family}
	}
	caller := r.Caller
	if caller == nil {
		caller = localclient.Client{}
	}
	result, err := caller.Call(ctx, c.socket, c.method, payload)
	if err != nil {
		code, message := classify(err)
		return r.failure(c.method, code, message)
	}
	return r.render(c, result)
}

func (r Runner) output(s string) int {
	if n, err := io.WriteString(r.Stdout, s); err != nil || n != len(s) {
		return 1
	}
	return 0
}
func (r Runner) failure(method string, code int, message string) int {
	if method != "up" && method != "down" && method != "status" && method != "ping" && method != "netcheck" {
		method = "command"
	}
	line := fmt.Sprintf("zedhub %s: %s\n", method, diag.Redact(message))
	if n, err := io.WriteString(r.Stderr, line); err != nil || n != len(line) {
		return 1
	}
	return code
}

func classify(err error) (int, string) {
	var remote *localclient.RemoteError
	if errors.As(err, &remote) {
		switch remote.Code {
		case "PERMISSION_DENIED":
			return 3, "permission denied accessing local agent socket (requires root or configured operator group)"
		case "INVALID_ARGUMENT", "UNIMPLEMENTED":
			return 2, "daemon rejected an invalid or unsupported operation"
		case "NOT_ENROLLED":
			return 5, "node is not enrolled; provide a pre-auth key via --preauth-key-file or --preauth-key-stdin"
		case "ENROLLMENT_FAILED":
			return 5, "enrollment rejected by controller (invalid, expired, revoked, or already consumed pre-auth key)"
		case "CONTROLLER_UNREACHABLE":
			return 4, "controller is unreachable; check the daemon controller configuration"
		case "NOT_CONNECTED":
			return 4, "overlay is not connected; the agent keeps trying; inspect daemon status"
		case "PEER_NOT_FOUND", "POLICY_DENIED":
			return 6, "peer is not in your authorized peer list or has no active echo grant"
		case "TIMEOUT":
			return 7, "operation timed out"
		case "BUSY":
			return 8, "daemon is busy with another operation; try again" // ADR-152
		case "GATE_CLOSED":
			return 1, "overlay packet gate is closed; inspect daemon status"
		default:
			return 1, "daemon rejected the operation; inspect daemon status"
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return 7, "operation timed out or was cancelled"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return 7, "operation timed out"
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return 3, "permission denied accessing local agent socket (requires root or configured operator group)"
	}
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return 4, "zedhubd is not reachable at the local agent socket (is zedhubd running?)"
	}
	if errors.Is(err, localclient.ErrProtocol) {
		return 1, "invalid daemon response or local protocol version mismatch"
	}
	return 1, "local agent operation failed; check daemon availability and protocol compatibility"
}
