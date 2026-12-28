package admin

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/store"
)

func runAdminGrant(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printAdminUsage(stdout)
		return nil
	}
	switch args[0] {
	case "create":
		return runGrantCreate(ctx, args[1:], stdout, opts)
	case "list":
		return runGrantList(ctx, args[1:], stdout, opts)
	case "revoke":
		return runGrantRevoke(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown grant subcommand", cli.ErrInvalidFlag)
	}
}

func runGrantCreate(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin grant create", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, sourceStr, destStr string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.StringVar(&sourceStr, "source", "", "Initiator node canonical UUID (required)")
	fs.StringVar(&destStr, "dest", "", "Responder node canonical UUID (required)")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	sourceID, err := store.ParseID(sourceStr)
	if err != nil {
		return fmt.Errorf("%w: invalid --source node id", store.ErrInvalidInput)
	}
	destID, err := store.ParseID(destStr)
	if err != nil {
		return fmt.Errorf("%w: invalid --dest node id", store.ErrInvalidInput)
	}
	if sourceID == destID {
		return fmt.Errorf("%w: self-grant is forbidden", store.ErrInvalidInput)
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
	srcNode, err := s.GetNode(ctx, netRec.NetworkID, sourceID)
	if err != nil {
		return err
	}
	dstNode, err := s.GetNode(ctx, netRec.NetworkID, destID)
	if err != nil {
		return err
	}
	if srcNode.Node.State != store.NodeStateActive || dstNode.Node.State != store.NodeStateActive {
		return store.ErrInvalidTransition
	}

	grantID, err := opts.NewID()
	if err != nil {
		return fmt.Errorf("generate grant id: %w", store.ErrStorage)
	}
	nowUnix := opts.Now().UTC().Unix()
	grant, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      grantID,
		NetworkID:    netRec.NetworkID,
		SourceNodeID: sourceID,
		DestNodeID:   destID,
		CreatedAt:    nowUnix,
		CreatedBy:    "host command: admin grant create",
		Audit: store.AuditInput{
			Actor:      "host command: admin grant create",
			Action:     store.AuditActionGrantCreate,
			TargetType: "echo_grant",
			TargetID:   &grantID,
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"sourceNodeId": sourceID.String(),
				"destNodeId":   destID.String(),
			}),
			OccurredAt: nowUnix,
		},
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "grant_id=%s network_id=%s source_node_id=%s dest_node_id=%s\n",
		grant.GrantID.String(),
		grant.NetworkID.String(),
		grant.SourceNodeID.String(),
		grant.DestNodeID.String(),
	)
	return nil
}

func runGrantList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin grant list", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, cursor string
	var limit int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum grants per page (1..200)")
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
	page, err := s.ListEchoGrants(ctx, netRec.NetworkID, store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}
	for _, g := range page.Items {
		_, _ = fmt.Fprintf(stdout, "grant_id=%s source_node_id=%s dest_node_id=%s created_at=%s\n",
			g.GrantID.String(),
			g.SourceNodeID.String(),
			g.DestNodeID.String(),
			time.Unix(g.CreatedAt, 0).UTC().Format(time.RFC3339),
		)
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runGrantRevoke(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin grant revoke", flag.ContinueOnError)
	var dbPath, pepperPath, networkTarget, sourceStr, destStr string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&networkTarget, "network", "", "Target network UUID or name (required)")
	fs.StringVar(&sourceStr, "source", "", "Initiator node canonical UUID (required)")
	fs.StringVar(&destStr, "dest", "", "Responder node canonical UUID (required)")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(networkTarget) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	sourceID, err := store.ParseID(sourceStr)
	if err != nil {
		return fmt.Errorf("%w: invalid --source node id", store.ErrInvalidInput)
	}
	destID, err := store.ParseID(destStr)
	if err != nil {
		return fmt.Errorf("%w: invalid --dest node id", store.ErrInvalidInput)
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
	if err := s.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
		NetworkID:    netRec.NetworkID,
		SourceNodeID: sourceID,
		DestNodeID:   destID,
		NowUnix:      nowUnix,
		Audit: store.AuditInput{
			Actor:      "host command: admin grant revoke",
			Action:     store.AuditActionGrantRevoke,
			TargetType: "echo_grant",
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"sourceNodeId": sourceID.String(),
				"destNodeId":   destID.String(),
			}),
			OccurredAt: nowUnix,
		},
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "network_id=%s source_node_id=%s dest_node_id=%s state=revoked\n",
		netRec.NetworkID.String(),
		sourceID.String(),
		destID.String(),
	)
	return nil
}
