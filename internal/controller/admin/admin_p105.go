package admin

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
)

const maxP1PreAuthExpiry = time.Duration(store.MaxPreAuthLifetimeSeconds) * time.Second

func runAdminPreAuthKey(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printAdminUsage(stdout)
		return nil
	}
	switch args[0] {
	case "create":
		return runPreAuthKeyCreate(ctx, args[1:], stdout, opts)
	case "list":
		return runPreAuthKeyList(ctx, args[1:], stdout, opts)
	case "revoke":
		return runPreAuthKeyRevoke(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown preauth-key subcommand", cli.ErrInvalidFlag)
	}
}

func runPreAuthKeyCreate(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin preauth-key create", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, expiryStr, tags string
	var reusable bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Path to 32-byte root-only pepper file (required)")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.BoolVar(&reusable, "reusable", false, "Allow multiple enrollments before expiry")
	fs.StringVar(&expiryStr, "expiry", "24h", "Pre-auth key lifetime (mandatory, <= 24h in P1)")
	fs.StringVar(&tags, "tags", "", "Unsupported in P1")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	if strings.TrimSpace(tags) != "" {
		return fmt.Errorf("%w: pre-auth key tags are unsupported in P1", store.ErrInvalidInput)
	}
	expDur, err := cli.ParseDuration(expiryStr)
	if err != nil {
		return fmt.Errorf("%w: invalid --expiry", store.ErrInvalidInput)
	}
	// P1-05/AB-01: expiry is stored in whole seconds; reject shorter lifetimes
	// before issuance so truncation cannot make validity depend on the clock.
	if expDur < time.Second || expDur > maxP1PreAuthExpiry {
		return fmt.Errorf("%w: --expiry must be >= 1s and <= 24h in P1", store.ErrInvalidInput)
	}

	pep, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath))
	if err != nil {
		return err
	}
	pepBytes, ok := pep.Bytes()
	if !ok {
		return fmt.Errorf("%w: invalid pepper material", store.ErrInvalidInput)
	}
	defer func() {
		for i := range pepBytes {
			pepBytes[i] = 0
		}
	}()

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	credID, err := opts.NewID()
	if err != nil {
		return fmt.Errorf("generate credential id: %w", store.ErrStorage)
	}
	key, err := preauthkey.Generate()
	if err != nil {
		return err
	}
	wireStr := key.WireValue()
	tokenBytes := []byte(wireStr)
	defer clear(tokenBytes)

	salt, lookupTag, verifier, err := store.NewPreAuthVerifierMaterial(pepBytes, tokenBytes)
	if err != nil {
		return err
	}

	now := opts.Now().UTC()
	nowUnix := now.Unix()
	expiresAt := now.Add(expDur).Unix()
	cred, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netRec.NetworkID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       lookupTag,
		Verifier:        verifier,
		Reusable:        reusable,
		CreatedAt:       nowUnix,
		ExpiresAt:       expiresAt,
		CreatedBy:       "host command: admin preauth-key create",
		Audit: store.AuditInput{
			Actor:        "host command: admin preauth-key create",
			Action:       "preauth_key.create",
			TargetType:   "preauth_credential",
			TargetID:     &credID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"reusable": reusable, "expiresAt": expiresAt}),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}

	// Secret key material is printed once to stdout on creation and never stored or logged (Hard rule 1).
	output := fmt.Appendf(nil, "credential_id=%s network_id=%s reusable=%t expires_at=%s key=%s\n",
		cred.CredentialID.String(),
		cred.NetworkID.String(),
		cred.Reusable,
		time.Unix(cred.ExpiresAt, 0).UTC().Format(time.RFC3339),
		wireStr,
	)
	defer clear(output)
	n, err := stdout.Write(output)
	if err != nil || n != len(output) {
		// P1-05/AB-21: issuance has committed, but failed one-time delivery is
		// not success, even for a short write without an error. Never retry or
		// expose a writer error, which may itself contain the credential.
		return fmt.Errorf("write pre-auth key: %w", store.ErrStorage)
	}
	return nil
}

func runPreAuthKeyList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin preauth-key list", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, cursor string
	var limit int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum keys per page (1..200)")
	fs.StringVar(&cursor, "cursor", "", "Opaque pagination cursor")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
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

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	page, err := s.ListPreAuthCredentials(ctx, netRec.NetworkID, store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}

	nowUnix := opts.Now().UTC().Unix()
	for _, c := range page.Items {
		_, _ = fmt.Fprintf(stdout, "id=%s reusable=%t use_count=%d state=%s created_at=%s expires_at=%s\n",
			c.CredentialID.String(),
			c.Reusable,
			c.UseCount,
			credentialState(c, nowUnix),
			time.Unix(c.CreatedAt, 0).UTC().Format(time.RFC3339),
			time.Unix(c.ExpiresAt, 0).UTC().Format(time.RFC3339),
		)
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runPreAuthKeyRevoke(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin preauth-key revoke", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: credential id is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	credID, err := store.ParseID(target)
	if err != nil {
		return fmt.Errorf("%w: invalid credential id", store.ErrInvalidInput)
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

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	cred, err := s.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID:    netRec.NetworkID,
		CredentialID: credID,
		RevokedAt:    nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin preauth-key revoke",
			Action:       "preauth_key.revoke",
			TargetType:   "preauth_credential",
			TargetID:     &credID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}
	revokedAt := nowUnix
	if cred.RevokedAt != nil {
		revokedAt = *cred.RevokedAt
	}
	_, _ = fmt.Fprintf(stdout, "id=%s network_id=%s state=revoked revoked_at=%s\n",
		cred.CredentialID.String(),
		cred.NetworkID.String(),
		time.Unix(revokedAt, 0).UTC().Format(time.RFC3339),
	)
	return nil
}

func credentialState(c store.PreAuthCredential, nowUnix int64) string {
	switch {
	case c.RevokedAt != nil:
		return "revoked"
	case c.ConsumedAt != nil && !c.Reusable:
		return "consumed"
	case c.ExpiresAt <= nowUnix:
		return "expired"
	default:
		return "active"
	}
}

func runAdminNode(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printAdminUsage(stdout)
		return nil
	}
	switch args[0] {
	case "list":
		return runNodeList(ctx, args[1:], stdout, opts)
	case "get", "inspect":
		return runNodeGet(ctx, args[1:], stdout, opts)
	case "rename":
		return runNodeRename(ctx, args[1:], stdout, opts)
	case "set-endpoint":
		return runNodeSetEndpoint(ctx, args[1:], stdout, opts)
	case "disable":
		return runNodeStateTransition(ctx, args[1:], stdout, opts, store.NodeStateDisabled, "node.disable", "admin node disable")
	case "enable":
		return runNodeStateTransition(ctx, args[1:], stdout, opts, store.NodeStateActive, "node.enable", "admin node enable")
	case "remove":
		return runNodeStateTransition(ctx, args[1:], stdout, opts, store.NodeStateRemoved, "node.remove", "admin node remove")
	default:
		return fmt.Errorf("%w: unknown node subcommand", cli.ErrInvalidFlag)
	}
}

func runNodeList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin node list", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, cursor string
	var limit int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum nodes per page (1..200)")
	fs.StringVar(&cursor, "cursor", "", "Opaque pagination cursor")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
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

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	page, err := s.ListNodes(ctx, netRec.NetworkID, store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}
	for _, nr := range page.Items {
		v4 := netip.AddrFrom4(nr.Allocation.IPv4)
		v6 := netip.AddrFrom16(nr.Allocation.IPv6)
		_, _ = fmt.Fprintf(stdout, "id=%s name=%s state=%s ipv4=%s ipv6=%s key_expires_at=%s\n",
			nr.Node.NodeID.String(),
			nr.Node.Name,
			nr.Node.State,
			v4.String(),
			v6.String(),
			time.Unix(nr.ActiveKey.ExpiresAt, 0).UTC().Format(time.RFC3339),
		)
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runNodeGet(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin node get", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: node id is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	nodeID, err := store.ParseID(target)
	if err != nil {
		return fmt.Errorf("%w: invalid node id", store.ErrInvalidInput)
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

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	nr, err := s.GetNode(ctx, netRec.NetworkID, nodeID)
	if err != nil {
		return err
	}
	v4 := netip.AddrFrom4(nr.Allocation.IPv4)
	v6 := netip.AddrFrom16(nr.Allocation.IPv6)
	epDisplay := nr.Node.Endpoint
	if epDisplay == "" {
		epDisplay = "none"
	}
	_, _ = fmt.Fprintf(stdout, "id=%s network_id=%s name=%s state=%s ipv4=%s ipv6=%s endpoint=%s machine_key=%s node_key=%s key_expires_at=%s created_at=%s updated_at=%s\n",
		nr.Node.NodeID.String(),
		nr.Node.NetworkID.String(),
		nr.Node.Name,
		nr.Node.State,
		v4.String(),
		v6.String(),
		epDisplay,
		hex.EncodeToString(nr.Node.MachinePubKey[:]),
		hex.EncodeToString(nr.ActiveKey.NodePubKey[:]),
		time.Unix(nr.ActiveKey.ExpiresAt, 0).UTC().Format(time.RFC3339),
		time.Unix(nr.Node.CreatedAt, 0).UTC().Format(time.RFC3339),
		time.Unix(nr.Node.UpdatedAt, 0).UTC().Format(time.RFC3339),
	)
	return nil
}

func runNodeRename(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin node rename", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, newName string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.StringVar(&newName, "name", "", "New node name (required)")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: node id is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	nodeID, err := store.ParseID(target)
	if err != nil {
		return fmt.Errorf("%w: invalid node id", store.ErrInvalidInput)
	}
	if err := validateNetworkName(newName); err != nil {
		return fmt.Errorf("%w: invalid node name", err)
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

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	nr, err := s.RenameNode(ctx, store.RenameNodeParams{
		NetworkID: netRec.NetworkID,
		NodeID:    nodeID,
		Name:      newName,
		NowUnix:   nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin node rename",
			Action:       "node.rename",
			TargetType:   "node",
			TargetID:     &nodeID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"name": newName}),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "id=%s network_id=%s name=%s state=%s\n",
		nr.Node.NodeID.String(),
		nr.Node.NetworkID.String(),
		nr.Node.Name,
		nr.Node.State,
	)
	return nil
}

func runNodeSetEndpoint(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin node set-endpoint", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, endpoint string
	var clearEndpoint bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.StringVar(&endpoint, "endpoint", "", "Numeric UDP endpoint ip:port or [ipv6]:port")
	fs.BoolVar(&clearEndpoint, "clear", false, "Clear the node endpoint")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: node id is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	nodeID, err := store.ParseID(target)
	if err != nil {
		return fmt.Errorf("%w: invalid node id", store.ErrInvalidInput)
	}
	endpoint = strings.TrimSpace(endpoint)
	if clearEndpoint == (endpoint != "") {
		return fmt.Errorf("%w: specify exactly one of --endpoint or --clear", store.ErrInvalidInput)
	}
	action := "node.endpoint.clear"
	if endpoint != "" {
		if err := controlproto.ValidateEndpoint(endpoint); err != nil {
			return fmt.Errorf("%w: invalid --endpoint", store.ErrInvalidInput)
		}
		action = "node.endpoint.set"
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

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	nr, err := s.SetNodeEndpoint(ctx, store.SetNodeEndpointParams{
		NetworkID: netRec.NetworkID,
		NodeID:    nodeID,
		Endpoint:  endpoint,
		NowUnix:   nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin node set-endpoint",
			Action:       action,
			TargetType:   "node",
			TargetID:     &nodeID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"endpointSet": endpoint != ""}),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}
	epDisplay := nr.Node.Endpoint
	if epDisplay == "" {
		epDisplay = "none"
	}
	_, _ = fmt.Fprintf(stdout, "id=%s network_id=%s endpoint=%s\n",
		nr.Node.NodeID.String(),
		nr.Node.NetworkID.String(),
		epDisplay,
	)
	return nil
}

func runNodeStateTransition(ctx context.Context, args []string, stdout io.Writer, opts Options, toState store.NodeState, auditAction, cmdLabel string) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin "+cmdLabel, flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: node id is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	nodeID, err := store.ParseID(target)
	if err != nil {
		return fmt.Errorf("%w: invalid node id", store.ErrInvalidInput)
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

	netRec, err := resolveNetwork(ctx, s, networkTarget)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	nr, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netRec.NetworkID,
		NodeID:    nodeID,
		ToState:   toState,
		NowUnix:   nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: " + cmdLabel,
			Action:       auditAction,
			TargetType:   "node",
			TargetID:     &nodeID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"toState": string(toState)}),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "id=%s network_id=%s name=%s state=%s\n",
		nr.Node.NodeID.String(),
		nr.Node.NetworkID.String(),
		nr.Node.Name,
		nr.Node.State,
	)
	return nil
}
