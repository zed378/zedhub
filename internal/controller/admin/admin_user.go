package admin

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// maxPasswordInputBytes caps password file and stdin reads (initial value, P3-01).
	maxPasswordInputBytes = 1024
	// maxListedRoleBindings bounds the owner pre-check scan (initial value).
	maxListedRoleBindings = 4096
)

var (
	errNotBootstrapped  = errors.New("controller installation is not bootstrapped; run admin bootstrap first")
	errOwnerExists      = errors.New("an owner account already exists")
	errPasswordInput    = errors.New("invalid password input: specify exactly one of --password-file or --password-stdin")
	errPasswordTooLarge = errors.New("password input exceeds 1024 byte limit")
	errPasswordFile     = errors.New("password file is missing, not a regular file, or has unsafe ownership or permissions")
)

func printUserUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin user <create-owner|create|list|reset-password|reset-totp|unlock|disable|enable|delete|revoke-sessions> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  create-owner              Create the first owner account after admin bootstrap (--username --password-file|--password-stdin [--display-name])")
	_, _ = fmt.Fprintln(w, "  create                    Create a local account (--username --password-file|--password-stdin [--display-name] [--role <role> [--network <id|name>]])")
	_, _ = fmt.Fprintln(w, "  list                      List non-deleted accounts (--limit 1..200 --cursor)")
	_, _ = fmt.Fprintln(w, "  reset-password <id|name>  Replace an account password and revoke all sessions (--password-file|--password-stdin)")
	_, _ = fmt.Fprintln(w, "  reset-totp <id|name>      Remove TOTP and recovery codes and revoke all sessions")
	_, _ = fmt.Fprintln(w, "  unlock <id|name>          Clear login throttle and lockout state")
	_, _ = fmt.Fprintln(w, "  disable <id|name>         Disable an account and revoke all sessions")
	_, _ = fmt.Fprintln(w, "  enable <id|name>          Enable a disabled account")
	_, _ = fmt.Fprintln(w, "  delete <id|name>          Permanently tombstone an account and revoke all sessions")
	_, _ = fmt.Fprintln(w, "  revoke-sessions <id|name> End all sessions and API tokens of an account")
}

func runAdminUser(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printUserUsage(stdout)
		return nil
	}
	switch args[0] {
	case "create-owner":
		return runUserCreateOwner(ctx, args[1:], stdout, opts)
	case "create":
		return runUserCreate(ctx, args[1:], stdout, opts)
	case "list":
		return runUserList(ctx, args[1:], stdout, opts)
	case "reset-password":
		return runUserResetPassword(ctx, args[1:], stdout, opts)
	case "reset-totp":
		return runUserResetTOTP(ctx, args[1:], stdout, opts)
	case "unlock":
		return runUserUnlock(ctx, args[1:], stdout, opts)
	case "disable":
		return runUserSetState(ctx, args[1:], stdout, opts, store.UserStateDisabled, store.AuditActionUserDisable, "admin user disable")
	case "enable":
		return runUserSetState(ctx, args[1:], stdout, opts, store.UserStateActive, store.AuditActionUserEnable, "admin user enable")
	case "delete":
		return runUserSetState(ctx, args[1:], stdout, opts, store.UserStateDeleted, store.AuditActionUserDelete, "admin user delete")
	case "revoke-sessions":
		return runUserRevokeSessions(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown user subcommand", cli.ErrInvalidFlag)
	}
}

func runUserCreateOwner(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin user create-owner", flag.ContinueOnError)
	var dbPath, pepperPath, rawUsername, displayName, passwordFile string
	var passwordStdin bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&rawUsername, "username", "", "Account username (lowercased ASCII, 3..64 bytes)")
	fs.StringVar(&displayName, "display-name", "", "Optional display name (<= 128 characters)")
	fs.StringVar(&passwordFile, "password-file", "", "Path to root-owned 0600 regular file containing the password (<= 1024 bytes)")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin (<= 1024 bytes)")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	visited := visitedFlags(fs)
	if err := validatePasswordSource(visited["password-file"], passwordFile, passwordStdin); err != nil {
		return err
	}
	username := normalizeUsername(rawUsername)
	if err := store.ValidateUsername(username); err != nil {
		return err
	}
	if err := validateDisplayName(displayName); err != nil {
		return err
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	pw, err := readPasswordInput(ctx, opts, visited["password-file"], passwordFile)
	if err != nil {
		return err
	}
	defer clear(pw)
	if err := password.CheckPolicy(pw); err != nil {
		return err
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	if _, err := s.GetInstallation(ctx); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w", errNotBootstrapped, store.ErrConflict)
		}
		return err
	}
	// Pre-check before spending Argon2id work; FirstOwnerOnly enforces this atomically.
	if exists, err := hasOwner(ctx, s); err != nil {
		return err
	} else if exists {
		return fmt.Errorf("%w: %w", errOwnerExists, store.ErrConflict)
	}

	userID, err := opts.NewID()
	if err != nil {
		return fmt.Errorf("generate user id: %w", store.ErrStorage)
	}
	pwHash, err := hashPassword(ctx, pw)
	clear(pw)
	if err != nil {
		return err
	}

	nowUnix := opts.Now().UTC().Unix()
	created, err := s.CreateUser(ctx, store.CreateUserParams{
		UserID:         userID,
		Username:       username,
		DisplayName:    displayName,
		PasswordHash:   pwHash,
		Grants:         []store.RoleGrant{{Role: store.RoleOwner}},
		FirstOwnerOnly: true,
		NowUnix:        nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin user create-owner",
			Action:       store.AuditActionUserCreate,
			TargetType:   "user",
			TargetID:     &userID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"userId": userID.String()}),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			if exists, checkErr := hasOwner(ctx, s); checkErr == nil && exists {
				return fmt.Errorf("%w: %w", errOwnerExists, store.ErrConflict)
			}
		}
		return err
	}
	printUserLine(stdout, created)
	_, _ = fmt.Fprintln(stdout, "note: the first login must set up TOTP")
	return nil
}

func runUserCreate(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin user create", flag.ContinueOnError)
	var dbPath, pepperPath, rawUsername, displayName, passwordFile, roleStr, networkTarget string
	var passwordStdin bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&rawUsername, "username", "", "Account username (lowercased ASCII, 3..64 bytes)")
	fs.StringVar(&displayName, "display-name", "", "Optional display name (<= 128 characters)")
	fs.StringVar(&passwordFile, "password-file", "", "Path to root-owned 0600 regular file containing the password (<= 1024 bytes)")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin (<= 1024 bytes)")
	fs.StringVar(&roleStr, "role", "", "Optional role: owner|network-admin|network-auditor|member")
	fs.StringVar(&networkTarget, "network", "", "Network UUID or name (required for non-owner roles, forbidden for owner)")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	visited := visitedFlags(fs)
	if err := validatePasswordSource(visited["password-file"], passwordFile, passwordStdin); err != nil {
		return err
	}
	username := normalizeUsername(rawUsername)
	if err := store.ValidateUsername(username); err != nil {
		return err
	}
	if err := validateDisplayName(displayName); err != nil {
		return err
	}

	var role store.Role
	hasRole := visited["role"]
	hasNetwork := visited["network"]
	if hasRole {
		role = store.Role(roleStr)
		if !role.IsValid() {
			return fmt.Errorf("%w: unknown role", store.ErrInvalidInput)
		}
		if role == store.RoleOwner && hasNetwork {
			return fmt.Errorf("%w: owner role takes no network", store.ErrInvalidInput)
		}
		if role != store.RoleOwner && strings.TrimSpace(networkTarget) == "" {
			return fmt.Errorf("%w: --network is required for this role", store.ErrInvalidInput)
		}
	} else if hasNetwork {
		return fmt.Errorf("%w: --network requires --role", store.ErrInvalidInput)
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	pw, err := readPasswordInput(ctx, opts, visited["password-file"], passwordFile)
	if err != nil {
		return err
	}
	defer clear(pw)
	if err := password.CheckPolicy(pw); err != nil {
		return err
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	var grants []store.RoleGrant
	if hasRole {
		if role == store.RoleOwner {
			grants = []store.RoleGrant{{Role: store.RoleOwner}}
		} else {
			netRec, err := resolveNetwork(ctx, s, networkTarget)
			if err != nil {
				return err
			}
			netID := netRec.NetworkID
			grants = []store.RoleGrant{{Role: role, NetworkID: &netID}}
		}
	}

	userID, err := opts.NewID()
	if err != nil {
		return fmt.Errorf("generate user id: %w", store.ErrStorage)
	}
	pwHash, err := hashPassword(ctx, pw)
	clear(pw)
	if err != nil {
		return err
	}

	nowUnix := opts.Now().UTC().Unix()
	created, err := s.CreateUser(ctx, store.CreateUserParams{
		UserID:       userID,
		Username:     username,
		DisplayName:  displayName,
		PasswordHash: pwHash,
		Grants:       grants,
		NowUnix:      nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin user create",
			Action:       store.AuditActionUserCreate,
			TargetType:   "user",
			TargetID:     &userID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"userId": userID.String()}),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}
	printUserLine(stdout, created)
	if created.TOTPRequired() {
		_, _ = fmt.Fprintln(stdout, "note: the first login must set up TOTP")
	}
	return nil
}

func runUserList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin user list", flag.ContinueOnError)
	var dbPath, pepperPath, cursor string
	var limit int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum accounts per page (1..200)")
	fs.StringVar(&cursor, "cursor", "", "Opaque pagination cursor")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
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

	page, err := s.ListUsers(ctx, nil, store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}
	for i := range page.Items {
		printUserLine(stdout, &page.Items[i])
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runUserResetPassword(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin user reset-password", flag.ContinueOnError)
	var dbPath, pepperPath, passwordFile string
	var passwordStdin bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&passwordFile, "password-file", "", "Path to root-owned 0600 regular file containing the password (<= 1024 bytes)")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin (<= 1024 bytes)")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: user id or name is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	visited := visitedFlags(fs)
	if err := validatePasswordSource(visited["password-file"], passwordFile, passwordStdin); err != nil {
		return err
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}

	pw, err := readPasswordInput(ctx, opts, visited["password-file"], passwordFile)
	if err != nil {
		return err
	}
	defer clear(pw)
	if err := password.CheckPolicy(pw); err != nil {
		return err
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	existing, err := resolveUser(ctx, s, target)
	if err != nil {
		return err
	}

	pwHash, err := hashPassword(ctx, pw)
	clear(pw)
	if err != nil {
		return err
	}

	nowUnix := opts.Now().UTC().Unix()
	userID := existing.User.UserID
	if err := s.SetPassword(ctx, store.SetPasswordParams{
		UserID:       userID,
		PasswordHash: pwHash,
		NowUnix:      nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin user reset-password",
			Action:       store.AuditActionUserPasswordReset,
			TargetType:   "user",
			TargetID:     &userID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"userId": userID.String()}),
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "user_id=%s username=%s password_reset=true sessions_revoked=true\n",
		userID.String(), existing.User.Username)
	return nil
}

func runUserResetTOTP(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin user reset-totp", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: user id or name is required", cli.ErrInvalidFlag)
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

	existing, err := resolveUser(ctx, s, target)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	userID := existing.User.UserID
	if err := s.ResetTOTP(ctx, store.UserActionParams{
		UserID:  userID,
		NowUnix: nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin user reset-totp",
			Action:       store.AuditActionTOTPReset,
			TargetType:   "user",
			TargetID:     &userID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"userId": userID.String()}),
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "user_id=%s username=%s totp_enabled=false sessions_revoked=true\n",
		userID.String(), existing.User.Username)
	if existing.TOTPRequired() {
		_, _ = fmt.Fprintln(stdout, "note: the next login must set up TOTP")
	}
	return nil
}

func runUserUnlock(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin user unlock", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: user id or name is required", cli.ErrInvalidFlag)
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

	existing, err := resolveUser(ctx, s, target)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	userID := existing.User.UserID
	if err := s.ClearLoginThrottle(ctx, store.UserActionParams{
		UserID:  userID,
		NowUnix: nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin user unlock",
			Action:       store.AuditActionUserUnlock,
			TargetType:   "user",
			TargetID:     &userID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"userId": userID.String()}),
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "user_id=%s username=%s unlocked=true\n",
		userID.String(), existing.User.Username)
	return nil
}

func runUserSetState(ctx context.Context, args []string, stdout io.Writer, opts Options, toState store.UserState, auditAction, cmdLabel string) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet(cmdLabel, flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: user id or name is required", cli.ErrInvalidFlag)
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

	existing, err := resolveUser(ctx, s, target)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	userID := existing.User.UserID
	updated, err := s.SetUserState(ctx, store.SetUserStateParams{
		UserID:  userID,
		State:   toState,
		NowUnix: nowUnix,
		Audit: store.AuditInput{
			Actor:      "host command: " + cmdLabel,
			Action:     auditAction,
			TargetType: "user",
			TargetID:   &userID,
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"userId":  userID.String(),
				"toState": string(toState),
			}),
			OccurredAt: nowUnix,
		},
	})
	if err != nil {
		return err
	}
	if toState == store.UserStateDeleted {
		_, _ = fmt.Fprintf(stdout, "deleted user %s\n", userID.String())
		return nil
	}
	printUserLine(stdout, updated)
	return nil
}

func runUserRevokeSessions(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin user revoke-sessions", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, remaining); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUserUsage(stdout)
		}
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: user id or name is required", cli.ErrInvalidFlag)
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

	existing, err := resolveUser(ctx, s, target)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	userID := existing.User.UserID
	count, err := s.RevokeUserSessions(ctx, store.UserActionParams{
		UserID:  userID,
		NowUnix: nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin user revoke-sessions",
			Action:       store.AuditActionSessionRevoke,
			TargetType:   "user",
			TargetID:     &userID,
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(map[string]any{"userId": userID.String()}),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "user_id=%s username=%s revoked_sessions=%d\n",
		userID.String(), existing.User.Username, count)
	return nil
}

func validatePasswordSource(hasFile bool, filePath string, useStdin bool) error {
	if hasFile == useStdin {
		return errPasswordInput
	}
	if hasFile && strings.TrimSpace(filePath) == "" {
		return errPasswordInput
	}
	return nil
}

func readPasswordInput(ctx context.Context, opts Options, useFile bool, filePath string) ([]byte, error) {
	if useFile {
		return opts.ReadPasswordFile(filePath)
	}
	return readPasswordStdin(ctx, opts.Stdin)
}

func readPasswordStdin(ctx context.Context, r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, errPasswordInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if closer, ok := r.(io.ReadCloser); ok {
		done := make(chan struct{})
		// Closing the input interrupts a blocking pipe read on cancellation (P1-12).
		stop := context.AfterFunc(ctx, func() {
			_ = closer.Close()
			close(done)
		})
		defer func() {
			if !stop() {
				<-done
			}
		}()
	}
	pw, err := readBoundedPassword(r)
	if ctx.Err() != nil {
		clear(pw)
		return nil, ctx.Err()
	}
	return pw, err
}

func readBoundedPassword(r io.Reader) ([]byte, error) {
	// One bounded stack buffer lets all read bytes be cleared, even on overflow (AB-21).
	var buf [maxPasswordInputBytes + 1]byte
	defer clear(buf[:])
	n := 0
	for n < len(buf) {
		read, err := r.Read(buf[n:])
		if read > 0 {
			n += read
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || read == 0 {
			return nil, errPasswordInput
		}
	}
	if n > maxPasswordInputBytes {
		return nil, errPasswordTooLarge
	}
	trimmed := stripOneTrailingLineEnd(buf[:n])
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return out, nil
}

func stripOneTrailingLineEnd(b []byte) []byte {
	if len(b) >= 2 && b[len(b)-2] == '\r' && b[len(b)-1] == '\n' {
		return b[:len(b)-2]
	}
	if len(b) > 0 && b[len(b)-1] == '\n' {
		return b[:len(b)-1]
	}
	return b
}

func hashPassword(ctx context.Context, pw []byte) (string, error) {
	hasher, err := password.New()
	if err != nil {
		return "", err
	}
	return hasher.Hash(ctx, pw)
}

// normalizeUsername lowercases ASCII letters only so non-ASCII characters are
// never folded into accepted ASCII bytes before ValidateUsername (ADR-195).
func normalizeUsername(raw string) string {
	b := []byte(raw)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func validateDisplayName(name string) error {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > store.MaxDisplayNameLen {
		return fmt.Errorf("%w: display name is not valid", store.ErrInvalidInput)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: display name is not valid", store.ErrInvalidInput)
		}
	}
	return nil
}

func hasOwner(ctx context.Context, repo store.Repository) (bool, error) {
	var cursor string
	seen := 0
	for {
		page, err := repo.ListRoleBindings(ctx, nil, store.PageRequest{
			Limit:  store.MaxPageLimit,
			Cursor: cursor,
		})
		if err != nil {
			return false, err
		}
		for _, b := range page.Items {
			if b.Role == store.RoleOwner {
				return true, nil
			}
		}
		seen += len(page.Items)
		if page.NextCursor == "" || seen >= maxListedRoleBindings {
			break
		}
		cursor = page.NextCursor
	}
	return false, nil
}

func resolveUser(ctx context.Context, repo store.Repository, target string) (*store.Principal, error) {
	if target == "" {
		return nil, fmt.Errorf("%w: user identifier is required", store.ErrInvalidInput)
	}
	if id, err := store.ParseID(target); err == nil {
		return repo.GetPrincipal(ctx, id)
	}
	if looksLikeNonCanonicalUUID(target) {
		return nil, fmt.Errorf("%w: identifier must be canonical lowercase UUID", store.ErrInvalidInput)
	}
	name := normalizeUsername(target)
	if err := store.ValidateUsername(name); err != nil {
		return nil, err
	}
	return repo.GetPrincipalByUsername(ctx, name)
}

func formatRoles(roles []store.RoleBinding) string {
	if len(roles) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(roles))
	for _, b := range roles {
		if b.NetworkID == nil {
			parts = append(parts, string(b.Role))
		} else {
			parts = append(parts, string(b.Role)+"@"+b.NetworkID.String())
		}
	}
	return strings.Join(parts, ",")
}

func printUserLine(w io.Writer, p *store.Principal) {
	_, _ = fmt.Fprintf(w, "user_id=%s username=%s state=%s roles=%s totp_enabled=%t\n",
		p.User.UserID.String(),
		p.User.Username,
		p.User.State,
		formatRoles(p.Roles),
		p.TOTPEnabled,
	)
}
