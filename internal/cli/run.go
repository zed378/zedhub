package cli

import (
	"bytes"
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
	Now            func() time.Time
	Wait           func(context.Context, time.Duration) error
}

const (
	enrollPollInterval = controlproto.EnrollPollInterval
	firstCallBusyLimit = 40 * time.Second
	rekeyBusyLimit     = 80 * time.Second // initial value
)

type command struct {
	method, socket, controller, keyFile, target string
	family                                      string
	network                                     string
	timeout, probeTimeout                       time.Duration
	json, keyStdin, ipv4, ipv6                  bool
	count                                       int
	abandonPending, login                       bool
	reauth, rotateKey                           bool
}

type pingPayload struct {
	Target    string `json:"target"`
	Count     int    `json:"count"`
	TimeoutMS int64  `json:"timeout_ms"`
	Family    string `json:"family"`
}

const usage = "Usage of zedhub:\n  zedhub [--socket path] [--timeout duration] [--json] up|down|status|netcheck|ping <node-id|overlay-address|name>\n  up: --network uuid (first enrollment) --controller domain|https-url --preauth-key-file path | --preauth-key-stdin | --login\n      --login requests a short code confirmed through the management API of the controller (the console page does not exist yet)\n      --reauth requests new keys by login (default, or with --login) or with --preauth-key-file | --preauth-key-stdin\n      --rotate-key replaces the keys of an enrolled node without a new login or key\n      --abandon-pending discards a failed pending enrollment before joining with the supplied key\n  ping: --ipv4 (default) | --ipv6 --count 1..20 --probe-timeout 100ms..10s\n  --version, -version   print version and exit\n  --help, -h           print usage\n"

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
		case "json", "preauth-key-stdin", "ipv4", "ipv6", "abandon-pending", "login", "reauth", "rotate-key":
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
	switch c.method {
	case "up", "down", "status", "ping", "netcheck":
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
		fs.BoolVar(&c.login, "login", false, "")
		fs.BoolVar(&c.reauth, "reauth", false, "")
		fs.BoolVar(&c.rotateKey, "rotate-key", false, "")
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
	networkSet := false
	controllerSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "network" {
			networkSet = true
			if controlproto.ValidateCanonicalUUID(c.network) != nil {
				invalidNetwork = true
			}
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
	if c.reauth && c.rotateKey {
		return c, errors.New("--reauth and --rotate-key cannot be combined")
	}
	if c.reauth && (controllerSet || networkSet || c.abandonPending) {
		return c, errors.New("--reauth cannot be combined with --controller, --network, or --abandon-pending")
	}
	if c.rotateKey && (controllerSet || networkSet || c.abandonPending || c.login || c.keyFile != "" || c.keyStdin) {
		return c, errors.New("--rotate-key cannot be combined with other enrollment flags")
	}
	if c.reauth && c.keyFile == "" && !c.keyStdin {
		c.login = true
	}
	if c.login && (c.keyFile != "" || c.keyStdin || c.abandonPending) {
		return c, errors.New("--login cannot be combined with --preauth-key-file, --preauth-key-stdin, or --abandon-pending")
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
	if c.method == "up" {
		return r.runUp(ctx, c)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var payload any = struct{}{}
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

// busyLimit bounds how long a first call waits for a busy daemon. An expired
// node keeps asking for its session and can hold all four attempts that the
// controller allows a machine in 60 seconds (ADR-040), so new keys wait longer.
func (c command) busyLimit() time.Duration {
	if c.reauth || c.rotateKey {
		return rekeyBusyLimit
	}
	return firstCallBusyLimit
}

func (r Runner) runUp(ctx context.Context, c command) int {
	var key []byte
	var err error
	if c.keyFile != "" {
		key, err = readSecretFile(c.keyFile)
	} else if c.keyStdin {
		readCtx, cancel := context.WithTimeout(ctx, c.timeout)
		key, err = readStdin(readCtx, r.Stdin)
		timedOut := readCtx.Err() != nil
		cancel()
		if err != nil && timedOut {
			clear(key)
			return r.failure(c.method, 7, "operation timed out or was cancelled")
		}
	}
	defer clear(key)
	if err != nil {
		if ctx.Err() != nil {
			return r.failure(c.method, 7, "operation timed out or was cancelled")
		}
		return r.failure(c.method, 2, errSecretInput.Error())
	}

	caller := r.Caller
	if caller == nil {
		caller = localclient.Client{}
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	wait := r.Wait
	if wait == nil {
		wait = waitTimer
	}

	firstCall := true
	newCode := c.login
	abandon := c.abandonPending
	var busyDeadline time.Time
	lastReason := ""
	lastFingerprint := ""
	var expiresAt int64
	retrying := false

	for {
		p := &UpPayload{
			ControllerURL:  c.controller,
			NetworkID:      c.network,
			AbandonPending: abandon,
			Login:          c.login,
			NewCode:        newCode,
			Reauth:         c.reauth,
			RotateKey:      c.rotateKey,
		}
		if len(key) > 0 {
			// localclient.Call wipes p.PreauthKey after writing, so clone per call.
			p.PreauthKey = bytes.Clone(key)
		}
		callCtx, cancel := context.WithTimeout(ctx, c.timeout)
		result, callErr := caller.Call(callCtx, c.socket, c.method, p)
		cancel()
		p.Wipe()

		if callErr != nil {
			if ctx.Err() != nil {
				return r.upInterrupted(c.method, retrying)
			}
			// Without a login a busy daemon ends the command at once (ADR-110).
			if isBusyError(callErr) && (c.login || c.reauth || c.rotateKey || !firstCall) {
				var d time.Duration
				if firstCall {
					if busyDeadline.IsZero() {
						busyDeadline = now().Add(c.busyLimit())
					}
					remaining := busyDeadline.Sub(now())
					if remaining <= 0 {
						code, message := classify(callErr)
						return r.failure(c.method, code, message)
					}
					d = min(enrollPollInterval, remaining)
				} else {
					if expiresAt > 0 && now().Unix() >= expiresAt {
						return r.upExpired(c, lastFingerprint)
					}
					d = enrollPollInterval
				}
				retrying = true
				if wait(ctx, d) != nil {
					return r.upInterrupted(c.method, true)
				}
				continue
			}
			if !firstCall && isTransientConnectionError(callErr) {
				if expiresAt > 0 && now().Unix() >= expiresAt {
					return r.upExpired(c, lastFingerprint)
				}
				if wait(ctx, enrollPollInterval) != nil {
					return r.upInterrupted(c.method, true)
				}
				continue
			}
			code, message := classify(callErr)
			if c.rotateKey && code == 5 {
				message = "the controller refused the key change; if the node key has expired, use --reauth"
			}
			return r.failure(c.method, code, message)
		}

		s, ok := decodeOperation(result)
		if !ok {
			return r.failure(c.method, 1, "invalid daemon response")
		}
		if s.State != "pending" {
			if !validState(s.State) {
				return r.failure(c.method, 1, "invalid daemon response")
			}
			return r.renderOperation(c, s)
		}

		firstCall = false
		newCode = false
		abandon = false
		busyDeadline = time.Time{}
		retrying = true

		pending := s.Pending
		lastFingerprint = pending.MachineFingerprint
		if pending.ExpiresAtUnix > 0 {
			expiresAt = pending.ExpiresAtUnix
		}
		if pending.Reason != lastReason {
			if c.json {
				exitCode := 0
				if pending.Reason == "rejected" || pending.Reason == "expired" {
					exitCode = 5
				}
				if outCode := r.jsonOutput(s, exitCode); outCode != 0 {
					return outCode
				}
			} else {
				if outCode := r.printPending(c.method, pending); outCode != 0 {
					return outCode
				}
			}
			lastReason = pending.Reason
		}
		if pending.Reason == "rejected" || pending.Reason == "expired" {
			return 5
		}
		if wait(ctx, enrollPollInterval) != nil {
			return r.upInterrupted(c.method, true)
		}
	}
}

func (r Runner) printPending(method string, p *pendingResult) int {
	switch p.Reason {
	case "login":
		if p.UserCode == "" {
			return 0
		}
		expires := time.Unix(p.ExpiresAtUnix, 0).UTC().Format(time.RFC3339)
		var text strings.Builder
		fmt.Fprintf(&text, "Sign in at %s and enter this code: %s\n", safeText(p.LoginOrigin), safeText(p.UserCode))
		fmt.Fprintf(&text, "Compare the fingerprint before you confirm: %s\n", safeText(p.MachineFingerprint))
		fmt.Fprintf(&text, "The code is valid until %s.\n", safeText(expires))
		return r.output(text.String())
	case "approval":
		return r.output("Waiting for approval by an administrator.\n")
	case "rejected":
		return r.failure(method, 5, "enrollment request was rejected")
	case "expired":
		return r.failure(method, 5, "enrollment request expired")
	default:
		return r.failure(method, 1, "invalid daemon response")
	}
}

func (r Runner) upExpired(c command, lastFingerprint string) int {
	if c.json {
		return r.jsonOutput(operationResult{
			State: "pending",
			Pending: &pendingResult{
				Reason:             "expired",
				MachineFingerprint: lastFingerprint,
			},
		}, 5)
	}
	return r.failure(c.method, 5, "enrollment request expired")
}

func (r Runner) upInterrupted(method string, waiting bool) int {
	if waiting {
		return r.failure(method, 7, "interrupted; run the same command to continue waiting")
	}
	return r.failure(method, 7, "operation timed out or was cancelled")
}

func waitTimer(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isBusyError(err error) bool {
	var remote *localclient.RemoteError
	return errors.As(err, &remote) && remote.Code == "BUSY"
}

func isTransientConnectionError(err error) bool {
	var remote *localclient.RemoteError
	if errors.As(err, &remote) {
		switch remote.Code {
		case "CONTROLLER_UNREACHABLE", "TIMEOUT", "NOT_CONNECTED":
			return true
		default:
			return false
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) || errors.Is(err, io.EOF) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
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
