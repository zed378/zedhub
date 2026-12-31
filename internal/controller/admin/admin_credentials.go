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

func printSessionUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin session <revoke-all> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  revoke-all  End every browser session across all users (requires --yes; without it prints counts only)")
}

func runAdminSession(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printSessionUsage(stdout)
		return nil
	}
	switch args[0] {
	case "revoke-all":
		return runSessionRevokeAll(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown session subcommand", cli.ErrInvalidFlag)
	}
}

func runSessionRevokeAll(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin session revoke-all", flag.ContinueOnError)
	var dbPath, pepperPath string
	var yes bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.BoolVar(&yes, "yes", false, "Confirm revocation of every browser session across all users")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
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

	if !yes {
		sessions, users, err := s.CountOpenSessions(ctx)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "open_sessions=%d affected_users=%d (re-run with --yes to revoke all sessions)\n", sessions, users)
		return nil
	}

	nowUnix := opts.Now().UTC().Unix()
	sessions, users, err := s.RevokeAllSessions(ctx, nowUnix, store.AuditInput{
		Actor:        "host command: admin session revoke-all",
		Action:       store.AuditActionSessionRevoke,
		TargetType:   "user",
		Outcome:      "success",
		MetadataJSON: "{}",
		OccurredAt:   nowUnix,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "revoked_sessions=%d affected_users=%d\n", sessions, users)
	return nil
}

func printAPITokenUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin api-token <list|revoke|revoke-all> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  list              List API token metadata without secrets (--limit 1..200 --cursor)")
	_, _ = fmt.Fprintln(w, "  revoke <token-id> Revoke one API token by canonical UUID")
	_, _ = fmt.Fprintln(w, "  revoke-all        Revoke every unrevoked API token (requires --yes; without it prints count only)")
}

func runAdminAPIToken(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printAPITokenUsage(stdout)
		return nil
	}
	switch args[0] {
	case "list":
		return runAPITokenList(ctx, args[1:], stdout, opts)
	case "revoke":
		return runAPITokenRevoke(ctx, args[1:], stdout, opts)
	case "revoke-all":
		return runAPITokenRevokeAll(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown api-token subcommand", cli.ErrInvalidFlag)
	}
}

func runAPITokenList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin api-token list", flag.ContinueOnError)
	var dbPath, pepperPath, cursor string
	var limit int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum API tokens per page (1..200)")
	fs.StringVar(&cursor, "cursor", "", "Opaque pagination cursor")
	if err := parseFlags(fs, args, stdout); err != nil {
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

	page, err := s.ListAPITokens(ctx, store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}
	for i := range page.Items {
		printAPITokenLine(stdout, &page.Items[i])
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runAPITokenRevoke(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin api-token revoke", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := parseFlags(fs, remaining, stdout); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: token id is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	tokenID, err := store.ParseID(target)
	if err != nil || tokenID.IsZero() {
		return fmt.Errorf("%w: invalid token id", store.ErrInvalidInput)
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
	if err := s.RevokeAPIToken(ctx, store.RevokeAPITokenParams{
		TokenID: tokenID,
		NowUnix: nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin api-token revoke",
			Action:       store.AuditActionTokenRevoke,
			TargetType:   "api_token",
			TargetID:     &tokenID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "token_id=%s revoked=true\n", tokenID.String())
	return nil
}

func runAPITokenRevokeAll(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin api-token revoke-all", flag.ContinueOnError)
	var dbPath, pepperPath string
	var yes bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.BoolVar(&yes, "yes", false, "Confirm revocation of every unrevoked API token")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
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

	if !yes {
		count, err := s.CountOpenAPITokens(ctx)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "open_api_tokens=%d (re-run with --yes to revoke all api tokens)\n", count)
		return nil
	}

	nowUnix := opts.Now().UTC().Unix()
	count, err := s.RevokeAllAPITokens(ctx, nowUnix, store.AuditInput{
		Actor:        "host command: admin api-token revoke-all",
		Action:       store.AuditActionTokenRevoke,
		TargetType:   "api_token",
		Outcome:      "success",
		MetadataJSON: "{}",
		OccurredAt:   nowUnix,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "revoked_api_tokens=%d\n", count)
	return nil
}

func printAPITokenLine(w io.Writer, t *store.APIToken) {
	networkID := "all"
	if t.NetworkID != nil {
		networkID = t.NetworkID.String()
	}
	lastUsedAt := "none"
	if t.LastUsedAt != nil {
		lastUsedAt = time.Unix(*t.LastUsedAt, 0).UTC().Format(time.RFC3339)
	}
	revokedAt := "none"
	if t.RevokedAt != nil {
		revokedAt = time.Unix(*t.RevokedAt, 0).UTC().Format(time.RFC3339)
	}
	revokedReason := "none"
	if t.RevokedReason != "" {
		revokedReason = t.RevokedReason
	}
	_, _ = fmt.Fprintf(w, "token_id=%s user_id=%s name=%s scopes=%s network_id=%s created_at=%s expires_at=%s last_used_at=%s revoked_at=%s revoked_reason=%s\n",
		t.TokenID.String(),
		t.UserID.String(),
		t.Name,
		strings.Join(t.Scopes, ","),
		networkID,
		time.Unix(t.CreatedAt, 0).UTC().Format(time.RFC3339),
		time.Unix(t.ExpiresAt, 0).UTC().Format(time.RFC3339),
		lastUsedAt,
		revokedAt,
		revokedReason,
	)
}
