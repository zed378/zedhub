package admin

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/joincode"
)

func runNodePending(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	var cmd networkCommand
	var limit int
	var cursor string
	fs := flag.NewFlagSet("admin node pending", flag.ContinueOnError)
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum requests per page (1..200)")
	fs.StringVar(&cursor, "cursor", "", "Opaque pagination cursor")
	if err := cmd.parse(fs, args, false, stdout); err != nil {
		return err
	}
	if limit < 1 || limit > store.MaxPageLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", store.ErrInvalidInput, store.MaxPageLimit)
	}
	s, network, err := cmd.open(ctx, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	page, err := s.ListJoinRequests(ctx, network, store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}
	for _, jr := range page.Items {
		name := jr.SuggestedName
		if name == "" {
			name = "none"
		}
		confirmedBy := "none"
		if jr.ConfirmedByUserID != nil {
			confirmedBy = jr.ConfirmedByUserID.String()
		}
		keyID := "none"
		if jr.CredentialID != nil {
			keyID = jr.CredentialID.String()
		}
		_, _ = fmt.Fprintf(stdout, "request_id=%s state=pending purpose=%s suggested_name=%s fingerprint=%s confirmed_by=%s preauth_key_id=%s created_at=%s expires_at=%s\n",
			jr.RequestID,
			jr.Purpose,
			name,
			joincode.Fingerprint(jr.MachinePubKey),
			confirmedBy,
			keyID,
			time.Unix(jr.CreatedAt, 0).UTC().Format(time.RFC3339),
			time.Unix(jr.ExpiresAt, 0).UTC().Format(time.RFC3339),
		)
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runNodeApprove(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	var cmd networkCommand
	var tags string
	fs := flag.NewFlagSet("admin node approve", flag.ContinueOnError)
	fs.StringVar(&tags, "tags", "", "Comma-separated tag IDs or names")
	if err := cmd.parse(fs, args, true, stdout); err != nil {
		return err
	}
	if visitedFlags(fs)["tags"] && strings.TrimSpace(tags) == "" {
		return fmt.Errorf("%w: --tags cannot be blank", store.ErrInvalidInput)
	}
	reqID, err := store.ParseID(cmd.target)
	if err != nil {
		return fmt.Errorf("%w: invalid request id", store.ErrInvalidInput)
	}
	s, network, err := cmd.open(ctx, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	tagIDs, allTags, err := resolveTagIDs(ctx, s, network, tags)
	if err != nil {
		return err
	}
	now := opts.Now().UTC().Unix()
	audit := hostAudit(fs.Name(), store.AuditActionJoinApprove, "join_request", reqID, now)
	if len(tagIDs) > 0 {
		ids := make([]string, len(tagIDs))
		for i, id := range tagIDs {
			ids[i] = id.String()
		}
		audit.MetadataJSON = marshalAuditMeta(map[string]any{"tagIds": ids})
	}
	res, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID:   network,
		RequestID:   reqID,
		TagIDs:      tagIDs,
		AllocateIPs: ipam.AllocateLowestFree,
		NowUnix:     now,
		Audit:       audit,
	})
	if err != nil {
		return err
	}
	if len(allTags) == 0 && len(res.Node.TagIDs) > 0 {
		allTags, err = s.ListTags(ctx, network)
		if err != nil {
			return err
		}
	}
	names, err := formatTags(allTags, res.Node.TagIDs)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "id=%s network_id=%s name=%s state=%s tags=%s owner=%s\n",
		res.Node.Node.NodeID, res.Node.Node.NetworkID, res.Node.Node.Name, res.Node.Node.State, names, formatOwner(res.Node.Node.OwnerUserID))
	return nil
}

func runNodeReject(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	var cmd networkCommand
	fs := flag.NewFlagSet("admin node reject", flag.ContinueOnError)
	if err := cmd.parse(fs, args, true, stdout); err != nil {
		return err
	}
	reqID, err := store.ParseID(cmd.target)
	if err != nil {
		return fmt.Errorf("%w: invalid request id", store.ErrInvalidInput)
	}
	s, network, err := cmd.open(ctx, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	now := opts.Now().UTC().Unix()
	jr, err := s.RejectJoinRequest(ctx, store.RejectJoinRequestParams{
		NetworkID: network,
		RequestID: reqID,
		NowUnix:   now,
		Audit:     hostAudit(fs.Name(), store.AuditActionJoinReject, "join_request", reqID, now),
	})
	if err != nil {
		return err
	}
	outcome := ""
	if jr.Outcome != nil {
		outcome = string(*jr.Outcome)
	}
	_, _ = fmt.Fprintf(stdout, "request_id=%s network_id=%s state=%s outcome=%s\n",
		jr.RequestID, jr.NetworkID, jr.State, outcome)
	return nil
}
