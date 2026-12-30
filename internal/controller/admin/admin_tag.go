package admin

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type networkCommand struct {
	dbPath, pepperPath, network, target string
}

func (c *networkCommand) parse(fs *flag.FlagSet, args []string, needsTarget bool, stdout io.Writer) error {
	fs.StringVar(&c.dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&c.pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&c.network, "network", "", "Target network UUID or name (required)")
	if needsTarget {
		c.target, args = extractLeadingTarget(args)
	}
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if needsTarget && c.target == "" {
		if fs.NArg() != 1 || fs.Arg(0) == "" {
			return fmt.Errorf("%w: target is required", cli.ErrInvalidFlag)
		}
		c.target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(c.network) == "" {
		return fmt.Errorf("%w: --network is required", store.ErrInvalidInput)
	}
	return nil
}

func (c networkCommand) open(ctx context.Context, guard HostGuard) (*sqlite.Store, store.ID, error) {
	if c.pepperPath != "" {
		if _, err := guard.LoadPepper(c.pepperPath, filepath.Dir(c.dbPath)); err != nil {
			return nil, store.ID{}, err
		}
	}
	s, err := openExistingAdminStore(ctx, c.dbPath, guard)
	if err != nil {
		return nil, store.ID{}, err
	}
	n, err := resolveNetwork(ctx, s, c.network)
	if err != nil {
		_ = s.Close()
		return nil, store.ID{}, err
	}
	return s, n.NetworkID, nil
}

func hostAudit(command, action, kind string, id store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor: "host command: " + command, Action: action, TargetType: kind, TargetID: &id,
		Outcome: "success", MetadataJSON: "{}", OccurredAt: now,
	}
}

func runAdminTag(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printAdminUsage(stdout)
		return nil
	}
	op := args[0]
	fs := flag.NewFlagSet("admin tag "+op, flag.ContinueOnError)
	var cmd networkCommand
	var name string
	switch op {
	case "create", "list", "delete":
	case "rename":
		fs.StringVar(&name, "name", "", "New tag name (required)")
	default:
		return fmt.Errorf("%w: unknown tag subcommand", cli.ErrInvalidFlag)
	}
	if err := cmd.parse(fs, args[1:], op != "list", stdout); err != nil {
		return err
	}
	if op == "create" {
		name = cmd.target
	}
	if op == "create" || op == "rename" {
		if err := store.ValidateTagName(name); err != nil {
			return err
		}
	}
	s, network, err := cmd.open(ctx, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	now := opts.Now().Unix()
	if op == "create" {
		id, err := opts.NewID()
		if err != nil {
			return fmt.Errorf("generate tag id: %w", store.ErrStorage)
		}
		tag, err := s.CreateTag(ctx, store.CreateTagParams{
			NetworkID: network, TagID: id, Name: name, NowUnix: now,
			Audit: hostAudit(fs.Name(), store.AuditActionTagCreate, "tag", id, now),
		})
		if err != nil {
			return err
		}
		printTag(stdout, *tag)
		return nil
	}
	tags, err := s.ListTags(ctx, network)
	if err != nil {
		return err
	}
	if op == "list" {
		for _, tag := range tags {
			printTag(stdout, tag)
		}
		return nil
	}
	id, err := resolveTag(tags, cmd.target)
	if err != nil {
		return err
	}
	if op == "delete" {
		if err := s.DeleteTag(ctx, store.DeleteTagParams{
			NetworkID: network, TagID: id, NowUnix: now,
			Audit: hostAudit(fs.Name(), store.AuditActionTagDelete, "tag", id, now),
		}); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "id=%s deleted=true\n", id)
		return nil
	}
	tag, err := s.RenameTag(ctx, store.RenameTagParams{
		NetworkID: network, TagID: id, Name: name, NowUnix: now,
		Audit: hostAudit(fs.Name(), store.AuditActionTagRename, "tag", id, now),
	})
	if err != nil {
		return err
	}
	printTag(stdout, *tag)
	return nil
}

func printTag(w io.Writer, tag store.NodeTag) {
	_, _ = fmt.Fprintf(w, "id=%s name=%s created_at=%s\n", tag.TagID, tag.Name, time.Unix(tag.CreatedAt, 0).UTC().Format(time.RFC3339))
}

func resolveTag(tags []store.NodeTag, target string) (store.ID, error) {
	id, err := store.ParseID(target)
	if err != nil {
		if err := store.ValidateTagName(target); err != nil {
			return store.ID{}, err
		}
	}
	for _, tag := range tags {
		if tag.Name == target || tag.TagID == id {
			return tag.TagID, nil
		}
	}
	return store.ID{}, store.ErrNotFound
}

func resolveTagIDs(ctx context.Context, repo store.Repository, network store.ID, value string) ([]store.ID, []store.NodeTag, error) {
	if value == "" {
		return nil, nil, nil
	}
	tags, err := repo.ListTags(ctx, network)
	if err != nil {
		return nil, nil, err
	}
	var ids []store.ID
	for entry := range strings.SplitSeq(value, ",") {
		if strings.TrimSpace(entry) == "" {
			return nil, nil, fmt.Errorf("%w: empty tag", store.ErrInvalidInput)
		}
		id, err := resolveTag(tags, entry)
		if err != nil {
			return nil, nil, store.ErrUnknownTag
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids, tags, nil
}

// ListTags is bounded and ordered by name, unlike the IDs on nodes and keys.
func formatTags(tags []store.NodeTag, ids []store.ID) (string, error) {
	if len(ids) == 0 {
		return "none", nil
	}
	names := make([]string, 0, len(ids))
	for _, tag := range tags {
		if slices.Contains(ids, tag.TagID) {
			names = append(names, tag.Name)
		}
	}
	if len(names) != len(ids) {
		return "", store.ErrUnknownTag
	}
	return strings.Join(names, ","), nil
}

func formatOwner(owner *store.ID) string {
	if owner == nil {
		return "none"
	}
	return owner.String()
}

func runNodeIdentity(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	op := args[0]
	fs := flag.NewFlagSet("admin node "+op, flag.ContinueOnError)
	var cmd networkCommand
	var value string
	if op == "tag" {
		fs.StringVar(&value, "tags", "", "Comma-separated tag IDs or names; empty clears all tags")
	} else {
		fs.StringVar(&value, "user", "", "Username or user ID (required)")
	}
	if err := cmd.parse(fs, args[1:], true, stdout); err != nil {
		return err
	}
	if op == "tag" && !visitedFlags(fs)["tags"] {
		return fmt.Errorf("%w: --tags is required", store.ErrInvalidInput)
	}
	if op == "set-owner" && value == "" {
		return fmt.Errorf("%w: --user is required", store.ErrInvalidInput)
	}
	node, err := store.ParseID(cmd.target)
	if err != nil {
		return err
	}
	s, network, err := cmd.open(ctx, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	now := opts.Now().Unix()
	var rec *store.NodeRecord
	var tags []store.NodeTag
	if op == "tag" {
		var ids []store.ID
		ids, tags, err = resolveTagIDs(ctx, s, network, value)
		if err != nil {
			return err
		}
		rec, err = s.SetNodeTags(ctx, store.SetNodeTagsParams{
			NetworkID: network, NodeID: node, TagIDs: ids, NowUnix: now,
			Audit: hostAudit(fs.Name(), store.AuditActionNodeTagsSet, "node", node, now),
		})
	} else {
		user, lookupErr := resolveUser(ctx, s, value)
		if lookupErr != nil {
			return lookupErr
		}
		rec, err = s.SetNodeOwner(ctx, store.SetNodeOwnerParams{
			NetworkID: network, NodeID: node, UserID: user.User.UserID, NowUnix: now,
			Audit: hostAudit(fs.Name(), store.AuditActionNodeOwnerSet, "node", node, now),
		})
	}
	if err != nil {
		return err
	}
	names, err := formatTags(tags, rec.TagIDs)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "id=%s network_id=%s name=%s state=%s tags=%s owner=%s\n",
		rec.Node.NodeID, rec.Node.NetworkID, rec.Node.Name, rec.Node.State, names, formatOwner(rec.Node.OwnerUserID))
	return nil
}
