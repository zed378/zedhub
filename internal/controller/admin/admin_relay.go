package admin

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/store"
)

func printRelayUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin relay <add|list|get|inspect|update|enable|disable|remove> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  add              Register an enabled relay (--name --hostname --tls-name --identity-key [--tcp-port 443] [--udp-stun-port 3478] [--ipv4] [--ipv6])")
	_, _ = fmt.Fprintln(w, "  list             List relays (--limit 1..200 --cursor --include-removed)")
	_, _ = fmt.Fprintln(w, "  get <id|name>    Inspect a relay (alias: inspect)")
	_, _ = fmt.Fprintln(w, "  update <id|name> Update specified fields (--clear-ipv4 / --clear-ipv6 clear addresses; empty values are refused)")
	_, _ = fmt.Fprintln(w, "  enable <id|name> Enable a disabled relay")
	_, _ = fmt.Fprintln(w, "  disable <id|name> Disable an enabled relay")
	_, _ = fmt.Fprintln(w, "  remove <id|name> Permanently tombstone and remove a relay")
}

func printRelayRevokeUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin relay-revoke <add|list> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  add --node <uuid>  Insert a manual relay token revocation cutoff for a node.")
	_, _ = fmt.Fprintln(w, "                     The node itself stays active, so a new token is possible afterwards.")
	_, _ = fmt.Fprintln(w, "  list               List unexpired relay token revocations (--limit 1..200 --cursor)")
}

func runAdminRelay(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printRelayUsage(stdout)
		return nil
	}
	switch args[0] {
	case "add":
		return runRelayAdd(ctx, args[1:], stdout, opts)
	case "list":
		return runRelayList(ctx, args[1:], stdout, opts)
	case "get", "inspect":
		return runRelayGet(ctx, args[1:], stdout, opts)
	case "update":
		return runRelayUpdate(ctx, args[1:], stdout, opts)
	case "enable":
		return runRelayStateTransition(ctx, args[1:], stdout, opts, relayStateEnable)
	case "disable":
		return runRelayStateTransition(ctx, args[1:], stdout, opts, relayStateDisable)
	case "remove":
		return runRelayStateTransition(ctx, args[1:], stdout, opts, relayStateRemove)
	default:
		return fmt.Errorf("%w: unknown relay subcommand", cli.ErrInvalidFlag)
	}
}

func runRelayAdd(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay add", flag.ContinueOnError)
	var dbPath, pepperPath, name, hostname, tlsName, identityKey, ipv4Str, ipv6Str string
	var tcpPort, udpStunPort int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&name, "name", "", "Unique relay name")
	fs.StringVar(&hostname, "hostname", "", "Relay DNS hostname or canonical IP literal")
	fs.StringVar(&tlsName, "tls-name", "", "Relay TLS server name (SNI/SAN)")
	fs.IntVar(&tcpPort, "tcp-port", int(store.DefaultRelayTCPPort), "Relay TCP/TLS port (1..65535)")
	fs.IntVar(&udpStunPort, "udp-stun-port", int(store.DefaultRelayUDPSTUNPort), "Relay UDP STUN port (0 disables, 1..65535)")
	fs.StringVar(&identityKey, "identity-key", "", "Unpadded base64url Ed25519 relay identity public key (32 bytes)")
	fs.StringVar(&ipv4Str, "ipv4", "", "Optional canonical IPv4 literal")
	fs.StringVar(&ipv6Str, "ipv6", "", "Optional canonical IPv6 literal")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayUsage(stdout)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}

	visited := visitedFlags(fs)
	if err := store.ValidateRelayName(name); err != nil {
		return err
	}
	if err := store.ValidateRelayHost(hostname); err != nil {
		return fmt.Errorf("%w: invalid relay hostname", store.ErrInvalidInput)
	}
	if err := store.ValidateRelayHost(tlsName); err != nil {
		return fmt.Errorf("%w: invalid relay tls_server_name", store.ErrInvalidInput)
	}
	if tcpPort < 1 || tcpPort > math.MaxUint16 {
		return fmt.Errorf("%w: invalid --tcp-port", store.ErrInvalidInput)
	}
	if udpStunPort < 0 || udpStunPort > math.MaxUint16 {
		return fmt.Errorf("%w: invalid --udp-stun-port", store.ErrInvalidInput)
	}
	pubKey, err := parseRelayIdentityKey(identityKey)
	if err != nil {
		return err
	}
	var ipv4 *([4]byte)
	if visited["ipv4"] {
		ipv4, err = parseRelayIPv4(ipv4Str)
		if err != nil {
			return err
		}
	}
	var ipv6 *([16]byte)
	if visited["ipv6"] {
		ipv6, err = parseRelayIPv6(ipv6Str)
		if err != nil {
			return err
		}
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	relayID, err := opts.NewID()
	if err != nil {
		return fmt.Errorf("generate relay id: %w", store.ErrStorage)
	}
	nowUnix := opts.Now().UTC().Unix()
	created, err := s.AddRelay(ctx, store.CreateRelayParams{
		RelayID:        relayID,
		Name:           name,
		Hostname:       hostname,
		TLSServerName:  tlsName,
		TCPPort:        uint16(tcpPort),
		UDPRelayPort:   0, // ADR-168: Phase 2 ships TCP/TLS only.
		UDPSTUNPort:    uint16(udpStunPort),
		IPv4Addr:       ipv4,
		IPv6Addr:       ipv6,
		IdentityPubKey: pubKey,
		NowUnix:        nowUnix,
		Audit: store.AuditInput{
			Actor:      "host command: admin relay add",
			Action:     store.AuditActionRelayAdd,
			TargetType: "relay",
			TargetID:   &relayID,
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"name":          name,
				"hostname":      hostname,
				"tlsServerName": tlsName,
				"tcpPort":       tcpPort,
				"udpStunPort":   udpStunPort,
			}),
			OccurredAt: nowUnix,
		},
	})
	if err != nil {
		return err
	}
	printRelayLine(stdout, created, true)
	return nil
}

func runRelayList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay list", flag.ContinueOnError)
	var dbPath, pepperPath, cursor string
	var limit int
	var includeRemoved bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum relays per page (1..200)")
	fs.StringVar(&cursor, "cursor", "", "Opaque pagination cursor")
	fs.BoolVar(&includeRemoved, "include-removed", false, "Include permanently removed relay tombstones")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayUsage(stdout)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if limit < 1 || limit > store.MaxPageLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", store.ErrInvalidInput, store.MaxPageLimit)
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	page, err := s.ListRelays(ctx, store.ListRelaysRequest{
		PageRequest:    store.PageRequest{Limit: limit, Cursor: cursor},
		IncludeRemoved: includeRemoved,
	})
	if err != nil {
		return err
	}
	for i := range page.Items {
		printRelayLine(stdout, &page.Items[i], false)
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runRelayGet(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin relay get", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: relay id or name is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	r, err := resolveRelay(ctx, s, target)
	if err != nil {
		return err
	}
	printRelayLine(stdout, r, true)
	return nil
}

func runRelayUpdate(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin relay update", flag.ContinueOnError)
	var dbPath, pepperPath, name, hostname, tlsName, identityKey, ipv4Str, ipv6Str string
	var tcpPort, udpStunPort int
	var clearIPv4, clearIPv6 bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&name, "name", "", "Updated relay name")
	fs.StringVar(&hostname, "hostname", "", "Updated relay DNS hostname or canonical IP literal")
	fs.StringVar(&tlsName, "tls-name", "", "Updated relay TLS server name (SNI/SAN)")
	fs.IntVar(&tcpPort, "tcp-port", 0, "Updated relay TCP/TLS port (1..65535)")
	fs.IntVar(&udpStunPort, "udp-stun-port", 0, "Updated relay UDP STUN port (0 disables, 1..65535)")
	fs.StringVar(&identityKey, "identity-key", "", "Updated unpadded base64url Ed25519 relay identity public key")
	fs.StringVar(&ipv4Str, "ipv4", "", "Updated canonical IPv4 literal (non-empty)")
	fs.StringVar(&ipv6Str, "ipv6", "", "Updated canonical IPv6 literal (non-empty)")
	fs.BoolVar(&clearIPv4, "clear-ipv4", false, "Clear the relay IPv4 address")
	fs.BoolVar(&clearIPv6, "clear-ipv6", false, "Clear the relay IPv6 address")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: relay id or name is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}

	visited := visitedFlags(fs)
	hasUpdate := visited["name"] || visited["hostname"] || visited["tls-name"] ||
		visited["tcp-port"] || visited["udp-stun-port"] || visited["identity-key"] ||
		visited["ipv4"] || visited["ipv6"] || clearIPv4 || clearIPv6
	if !hasUpdate {
		return fmt.Errorf("%w: at least one update flag is required", store.ErrInvalidInput)
	}
	if visited["ipv4"] && clearIPv4 {
		return fmt.Errorf("%w: specify at most one of --ipv4 or --clear-ipv4", store.ErrInvalidInput)
	}
	if visited["ipv6"] && clearIPv6 {
		return fmt.Errorf("%w: specify at most one of --ipv6 or --clear-ipv6", store.ErrInvalidInput)
	}

	if visited["name"] {
		if err := store.ValidateRelayName(name); err != nil {
			return err
		}
	}
	if visited["hostname"] {
		if err := store.ValidateRelayHost(hostname); err != nil {
			return fmt.Errorf("%w: invalid relay hostname", store.ErrInvalidInput)
		}
	}
	if visited["tls-name"] {
		if err := store.ValidateRelayHost(tlsName); err != nil {
			return fmt.Errorf("%w: invalid relay tls_server_name", store.ErrInvalidInput)
		}
	}
	if visited["tcp-port"] && (tcpPort < 1 || tcpPort > math.MaxUint16) {
		return fmt.Errorf("%w: invalid --tcp-port", store.ErrInvalidInput)
	}
	if visited["udp-stun-port"] && (udpStunPort < 0 || udpStunPort > math.MaxUint16) {
		return fmt.Errorf("%w: invalid --udp-stun-port", store.ErrInvalidInput)
	}
	var newPubKey [32]byte
	if visited["identity-key"] {
		var err error
		newPubKey, err = parseRelayIdentityKey(identityKey)
		if err != nil {
			return err
		}
	}
	var newIPv4 *([4]byte)
	if visited["ipv4"] {
		var err error
		newIPv4, err = parseRelayIPv4(ipv4Str)
		if err != nil {
			return err
		}
	}
	var newIPv6 *([16]byte)
	if visited["ipv6"] {
		var err error
		newIPv6, err = parseRelayIPv6(ipv6Str)
		if err != nil {
			return err
		}
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	existing, err := resolveRelay(ctx, s, target)
	if err != nil {
		return err
	}
	if existing.RemovedAt != nil {
		return store.ErrInvalidTransition
	}

	params := store.UpdateRelayParams{
		RelayID:        existing.RelayID,
		Expected:       existing,
		Name:           existing.Name,
		Hostname:       existing.Hostname,
		TLSServerName:  existing.TLSServerName,
		TCPPort:        existing.TCPPort,
		UDPRelayPort:   0, // ADR-168: Phase 2 ships TCP/TLS only.
		UDPSTUNPort:    existing.UDPSTUNPort,
		IPv4Addr:       existing.IPv4Addr,
		IPv6Addr:       existing.IPv6Addr,
		IdentityPubKey: existing.IdentityPubKey,
	}
	if visited["name"] {
		params.Name = name
	}
	if visited["hostname"] {
		params.Hostname = hostname
	}
	if visited["tls-name"] {
		params.TLSServerName = tlsName
	}
	if visited["tcp-port"] {
		params.TCPPort = uint16(tcpPort) // #nosec G115 -- range checked above.
	}
	if visited["udp-stun-port"] {
		params.UDPSTUNPort = uint16(udpStunPort) // #nosec G115 -- range checked above.
	}
	if visited["identity-key"] {
		params.IdentityPubKey = newPubKey
	}
	if clearIPv4 {
		params.IPv4Addr = nil
	} else if visited["ipv4"] {
		params.IPv4Addr = newIPv4
	}
	if clearIPv6 {
		params.IPv6Addr = nil
	} else if visited["ipv6"] {
		params.IPv6Addr = newIPv6
	}

	nowUnix := opts.Now().UTC().Unix()
	relayID := existing.RelayID
	params.NowUnix = nowUnix
	params.Audit = store.AuditInput{
		Actor:      "host command: admin relay update",
		Action:     store.AuditActionRelayUpdate,
		TargetType: "relay",
		TargetID:   &relayID,
		Outcome:    "success",
		MetadataJSON: marshalAuditMeta(map[string]any{
			"name":          params.Name,
			"hostname":      params.Hostname,
			"tlsServerName": params.TLSServerName,
			"tcpPort":       params.TCPPort,
			"udpStunPort":   params.UDPSTUNPort,
		}),
		OccurredAt: nowUnix,
	}

	updated, err := s.UpdateRelay(ctx, params)
	if err != nil {
		return err
	}
	printRelayLine(stdout, updated, true)
	return nil
}

type relayStateOp uint8

const (
	relayStateEnable relayStateOp = iota + 1
	relayStateDisable
	relayStateRemove
)

func runRelayStateTransition(ctx context.Context, args []string, stdout io.Writer, opts Options, op relayStateOp) error {
	var cmdLabel, auditAction string
	switch op {
	case relayStateEnable:
		cmdLabel = "admin relay enable"
		auditAction = store.AuditActionRelayEnable
	case relayStateDisable:
		cmdLabel = "admin relay disable"
		auditAction = store.AuditActionRelayDisable
	case relayStateRemove:
		cmdLabel = "admin relay remove"
		auditAction = store.AuditActionRelayRemove
	default:
		return cli.ErrInvalidFlag
	}

	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet(cmdLabel, flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: relay id or name is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	existing, err := resolveRelay(ctx, s, target)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	relayID := existing.RelayID
	params := store.RelayStateParams{
		RelayID: relayID,
		NowUnix: nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: " + cmdLabel,
			Action:       auditAction,
			TargetType:   "relay",
			TargetID:     &relayID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"name": existing.Name}),
			OccurredAt:   nowUnix,
		},
	}

	var updated *store.Relay
	switch op {
	case relayStateEnable:
		updated, err = s.EnableRelay(ctx, params)
	case relayStateDisable:
		updated, err = s.DisableRelay(ctx, params)
	case relayStateRemove:
		updated, err = s.RemoveRelay(ctx, params)
	}
	if err != nil {
		return err
	}
	printRelayLine(stdout, updated, false)
	return nil
}

func runAdminRelayRevoke(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printRelayRevokeUsage(stdout)
		return nil
	}
	switch args[0] {
	case "add":
		return runRelayRevokeAdd(ctx, args[1:], stdout, opts)
	case "list":
		return runRelayRevokeList(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown relay-revoke subcommand", cli.ErrInvalidFlag)
	}
}

func runRelayRevokeAdd(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay-revoke add", flag.ContinueOnError)
	var dbPath, pepperPath, nodeStr string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&nodeStr, "node", "", "Target node canonical UUID (node stays active; new tokens allowed)")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayRevokeUsage(stdout)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	nodeID, err := store.ParseID(nodeStr)
	if err != nil {
		return fmt.Errorf("%w: invalid --node id", store.ErrInvalidInput)
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	nowUnix := opts.Now().UTC().Unix()
	rev, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  nodeID,
		NowUnix: nowUnix,
		Audit: store.AuditInput{
			Actor:      "host command: admin relay-revoke add",
			Action:     store.AuditActionRelayTokenRevoke,
			TargetType: "relay_revocation",
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"nodeId": nodeID.String(),
				"reason": string(store.RelayRevocationManual),
			}),
			OccurredAt: nowUnix,
		},
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "revocation_id=%s network_id=%s node_id=%s revoked_before_unix_s=%d expires_at=%s reason=%s\n",
		rev.RevocationID.String(),
		rev.NetworkID.String(),
		rev.NodeID.String(),
		rev.RevokedBeforeUnixS,
		time.Unix(rev.ExpiresAt, 0).UTC().Format(time.RFC3339),
		rev.Reason,
	)
	return nil
}

func runRelayRevokeList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay-revoke list", flag.ContinueOnError)
	var dbPath, pepperPath, cursor string
	var limit int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum revocations per page (1..200)")
	fs.StringVar(&cursor, "cursor", "", "Opaque pagination cursor")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayRevokeUsage(stdout)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if limit < 1 || limit > store.MaxPageLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", store.ErrInvalidInput, store.MaxPageLimit)
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	page, err := s.ListRelayRevocations(ctx, opts.Now().UTC().Unix(), store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}
	for _, r := range page.Items {
		_, _ = fmt.Fprintf(stdout, "revocation_id=%s network_id=%s node_id=%s revoked_before_unix_s=%d expires_at=%s reason=%s created_at=%s\n",
			r.RevocationID.String(),
			r.NetworkID.String(),
			r.NodeID.String(),
			r.RevokedBeforeUnixS,
			time.Unix(r.ExpiresAt, 0).UTC().Format(time.RFC3339),
			r.Reason,
			time.Unix(r.CreatedAt, 0).UTC().Format(time.RFC3339),
		)
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

// resolveRelay accepts a relay UUID or name. Removed relays are found too, because
// their names stay reserved.
func resolveRelay(ctx context.Context, repo store.Repository, target string) (*store.Relay, error) {
	if target == "" {
		return nil, fmt.Errorf("%w: relay identifier is required", store.ErrInvalidInput)
	}
	if id, err := store.ParseID(target); err == nil {
		return repo.GetRelay(ctx, id)
	}
	if looksLikeNonCanonicalUUID(target) {
		return nil, fmt.Errorf("%w: identifier must be canonical lowercase UUID", store.ErrInvalidInput)
	}
	return repo.GetRelayByName(ctx, target)
}

// parseRelayIdentityKey decodes a strict unpadded base64url 32-byte Ed25519 public key
// matching the CLI base64.RawURLEncoding.Strict() convention (internal/cli/secret.go).
func parseRelayIdentityKey(raw string) ([32]byte, error) {
	if len(raw) != base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) {
		return [32]byte{}, fmt.Errorf("%w: invalid --identity-key", store.ErrInvalidInput)
	}
	var out [32]byte
	n, err := base64.RawURLEncoding.Strict().Decode(out[:], []byte(raw))
	if err != nil || n != ed25519.PublicKeySize || out == ([32]byte{}) {
		return [32]byte{}, fmt.Errorf("%w: invalid --identity-key", store.ErrInvalidInput)
	}
	return out, nil
}

func parseRelayIPv4(raw string) (*[4]byte, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, fmt.Errorf("%w: invalid --ipv4", store.ErrInvalidInput)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || !addr.Is4() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.String() != raw {
		return nil, fmt.Errorf("%w: invalid --ipv4", store.ErrInvalidInput)
	}
	a4 := addr.As4()
	return &a4, nil
}

func parseRelayIPv6(raw string) (*[16]byte, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, fmt.Errorf("%w: invalid --ipv6", store.ErrInvalidInput)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || !addr.Is6() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr.String() != raw {
		return nil, fmt.Errorf("%w: invalid --ipv6", store.ErrInvalidInput)
	}
	a6 := addr.As16()
	return &a6, nil
}

func visitedFlags(fs *flag.FlagSet) map[string]bool {
	out := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		out[f.Name] = true
	})
	return out
}

func relayStateString(r *store.Relay) string {
	switch {
	case r.RemovedAt != nil:
		return "removed"
	case r.Enabled:
		return "enabled"
	default:
		return "disabled"
	}
}

func printRelayLine(w io.Writer, r *store.Relay, detailed bool) {
	ipv4 := "none"
	if r.IPv4Addr != nil {
		ipv4 = netip.AddrFrom4(*r.IPv4Addr).String()
	}
	ipv6 := "none"
	if r.IPv6Addr != nil {
		ipv6 = netip.AddrFrom16(*r.IPv6Addr).String()
	}
	state := relayStateString(r)
	if !detailed {
		_, _ = fmt.Fprintf(w, "relay_id=%s name=%s hostname=%s tls_server_name=%s tcp_port=%d udp_relay_port=%d udp_stun_port=%d ipv4=%s ipv6=%s enabled=%t state=%s\n",
			r.RelayID.String(),
			r.Name,
			r.Hostname,
			r.TLSServerName,
			r.TCPPort,
			r.UDPRelayPort,
			r.UDPSTUNPort,
			ipv4,
			ipv6,
			r.Enabled,
			state,
		)
		return
	}
	removedAt := "none"
	if r.RemovedAt != nil {
		removedAt = time.Unix(*r.RemovedAt, 0).UTC().Format(time.RFC3339)
	}
	_, _ = fmt.Fprintf(w, "relay_id=%s name=%s hostname=%s tls_server_name=%s tcp_port=%d udp_relay_port=%d udp_stun_port=%d ipv4=%s ipv6=%s identity_key=%s enabled=%t state=%s created_at=%s updated_at=%s removed_at=%s\n",
		r.RelayID.String(),
		r.Name,
		r.Hostname,
		r.TLSServerName,
		r.TCPPort,
		r.UDPRelayPort,
		r.UDPSTUNPort,
		ipv4,
		ipv6,
		base64.RawURLEncoding.EncodeToString(r.IdentityPubKey[:]),
		r.Enabled,
		state,
		time.Unix(r.CreatedAt, 0).UTC().Format(time.RFC3339),
		time.Unix(r.UpdatedAt, 0).UTC().Format(time.RFC3339),
		removedAt,
	)
}
