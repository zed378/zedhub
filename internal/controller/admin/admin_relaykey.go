package admin

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"slices"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// DefaultRelayKeyDir is the default Linux directory for Ed25519 relay-token
	// signing key seed files, beside filepath.Dir(DefaultDBPath) and outside the
	// SQLite database directory (P2-04 section 14.1). The repository defines no
	// default pepper path (--pepper-file defaults to empty).
	DefaultRelayKeyDir = "/var/lib/zedhub/relay-keys"

	maxListedRelaySigningKeys = 4096

	// relayKeyConfirmTimeout bounds the read after a failed commit (initial value).
	relayKeyConfirmTimeout = 5 * time.Second
)

var (
	errRelayKeyCommitFailed  = errors.New("relay signing key metadata commit failed")
	errRelayKeyCleanupFailed = errors.New("failed to remove obsolete relay signing key file")
	errRelayKeyFileKept      = errors.New("relay signing key file kept because its database state is not confirmed; check admin relay-key status")
)

// RelayKeyDir abstracts the custody directory for Ed25519 relay-token signing
// key seed files so admin commands can be tested without Linux filesystem
// permissions (P2-04 section 14.1). *relaykey.Dir implements this interface.
type RelayKeyDir interface {
	Generate() (relaykey.Key, [relaykey.KeyIDSize]byte, error)
	Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error)
	Remove(id [relaykey.KeyIDSize]byte) error
	List() ([][relaykey.KeyIDSize]byte, int, error)
}

func printRelayKeyUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin relay-key <status|generate|rotate|retire> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  status    List relay signing key metadata and states")
	_, _ = fmt.Fprintln(w, "  generate  Generate and activate the first relay signing key (refuses if active or pending exists)")
	_, _ = fmt.Fprintln(w, "  rotate    Generate a pending replacement key (+2m activation, +10m verify-only overlap)")
	_, _ = fmt.Fprintln(w, "  retire    Retire a key immediately (--key-id <hex> [--compromised] [--force-no-signing])")
}

func runAdminRelayKey(ctx context.Context, args []string, stdout, stderr io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printRelayKeyUsage(stdout)
		return nil
	}
	switch args[0] {
	case "status":
		return runRelayKeyStatus(ctx, args[1:], stdout, opts)
	case "generate":
		return runRelayKeyGenerate(ctx, args[1:], stdout, stderr, opts)
	case "rotate":
		return runRelayKeyRotate(ctx, args[1:], stdout, stderr, opts)
	case "retire":
		return runRelayKeyRetire(ctx, args[1:], stdout, stderr, opts)
	default:
		return fmt.Errorf("%w: unknown relay-key subcommand", cli.ErrInvalidFlag)
	}
}

func runRelayKeyStatus(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay-key status", flag.ContinueOnError)
	var dbPath, keyDirPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&keyDirPath, "relay-key-dir", DefaultRelayKeyDir, "Root-only relay signing key directory outside the DB directory")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayKeyUsage(stdout)
		}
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
	if _, err := opts.OpenRelayKeyDir(keyDirPath, filepath.Dir(dbPath)); err != nil {
		return err
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	keys, err := listAllRelaySigningKeys(ctx, s)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	sel := relaykey.Select(keys, nowUnix)
	for i := range keys {
		printRelayKeyLine(stdout, &keys[i], relaySigningKeyState(&keys[i], sel, nowUnix))
	}
	return nil
}

func runRelayKeyGenerate(ctx context.Context, args []string, stdout, stderr io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay-key generate", flag.ContinueOnError)
	var dbPath, keyDirPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&keyDirPath, "relay-key-dir", DefaultRelayKeyDir, "Root-only relay signing key directory outside the DB directory")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayKeyUsage(stdout)
		}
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
	keyDir, err := opts.OpenRelayKeyDir(keyDirPath, filepath.Dir(dbPath))
	if err != nil {
		return err
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	nowUnix := opts.Now().UTC().Unix()
	existing, err := listAllRelaySigningKeys(ctx, s)
	if err != nil {
		return err
	}
	sel := relaykey.Select(existing, nowUnix)
	if sel.HasActive || hasPendingRelaySigningKey(existing, nowUnix) || countAdvertisedRelaySigningKeys(existing, nowUnix) >= store.MaxRelaySigningKeys {
		return store.ErrConflict
	}

	// P2-04 section 14.2: write and sync the seed file before inserting the DB row and audit event.
	newKey, newKeyID, err := keyDir.Generate()
	if err != nil {
		return err
	}
	pubKey, ok := newKey.PublicKey()
	newKey.Zero()
	if !ok {
		removeNewKeyOrWarn(keyDir, newKeyID, stderr)
		return relaykey.ErrInvalidKey
	}
	keyIDHex := hex.EncodeToString(newKeyID[:])

	created, err := s.GenerateRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      newKeyID,
		PublicKey:  pubKey,
		CreatedAt:  nowUnix,
		ActivateAt: nowUnix,
		Audit: store.AuditInput{
			Actor:      "host command: admin relay-key generate",
			Action:     store.AuditActionRelayKeyGenerate,
			TargetType: "relay_signing_key",
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"keyId": keyIDHex,
			}),
			OccurredAt: nowUnix,
		},
	})
	if err != nil {
		removeUncommittedKeyOrWarn(ctx, s, keyDir, newKeyID, stderr)
		return fmt.Errorf("%w: %w", errRelayKeyCommitFailed, err)
	}

	printRelayKeyLine(stdout, created, "active")
	cleanupDeletableRelayKeys(ctx, s, keyDir, nowUnix, stderr)
	return nil
}

func runRelayKeyRotate(ctx context.Context, args []string, stdout, stderr io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay-key rotate", flag.ContinueOnError)
	var dbPath, keyDirPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&keyDirPath, "relay-key-dir", DefaultRelayKeyDir, "Root-only relay signing key directory outside the DB directory")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayKeyUsage(stdout)
		}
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
	keyDir, err := opts.OpenRelayKeyDir(keyDirPath, filepath.Dir(dbPath))
	if err != nil {
		return err
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	nowUnix := opts.Now().UTC().Unix()
	if nowUnix > math.MaxInt64-store.RelayKeyActivateLeadSeconds-store.RelayKeyVerifyOverlapSeconds {
		return fmt.Errorf("%w: signing key timestamp overflow", store.ErrInvalidInput)
	}
	existing, err := listAllRelaySigningKeys(ctx, s)
	if err != nil {
		return err
	}
	sel := relaykey.Select(existing, nowUnix)
	if !sel.HasActive || hasPendingRelaySigningKey(existing, nowUnix) || countAdvertisedRelaySigningKeys(existing, nowUnix) >= store.MaxRelaySigningKeys {
		return store.ErrConflict
	}

	// P2-04 section 14.2: write and sync the seed file before inserting the DB row and audit event.
	newKey, newKeyID, err := keyDir.Generate()
	if err != nil {
		return err
	}
	pubKey, ok := newKey.PublicKey()
	newKey.Zero()
	if !ok {
		removeNewKeyOrWarn(keyDir, newKeyID, stderr)
		return relaykey.ErrInvalidKey
	}

	activateAt := nowUnix + store.RelayKeyActivateLeadSeconds
	newKeyHex := hex.EncodeToString(newKeyID[:])
	prevKeyHex := hex.EncodeToString(sel.SigningKeyID[:])
	rot, err := s.RotateRelaySigningKey(ctx, store.RotateRelaySigningKeyParams{
		KeyID:                 newKeyID,
		PublicKey:             pubKey,
		CreatedAt:             nowUnix,
		ActivateAt:            activateAt,
		ExpectedPreviousKeyID: sel.SigningKeyID,
		Audit: store.AuditInput{
			Actor:      "host command: admin relay-key rotate",
			Action:     store.AuditActionRelayKeyRotate,
			TargetType: "relay_signing_key",
			Outcome:    "success",
			MetadataJSON: marshalAuditMeta(map[string]any{
				"keyId":         newKeyHex,
				"previousKeyId": prevKeyHex,
				"activateAt":    activateAt,
				"verifyUntil":   activateAt + store.RelayKeyVerifyOverlapSeconds,
			}),
			OccurredAt: nowUnix,
		},
	})
	if err != nil {
		removeUncommittedKeyOrWarn(ctx, s, keyDir, newKeyID, stderr)
		return fmt.Errorf("%w: %w", errRelayKeyCommitFailed, err)
	}

	_, _ = fmt.Fprintf(stdout, "key_id=%s previous_key_id=%s state=pending created_at=%s activate_at=%s verify_until=none previous_verify_until=%s public_key=%s\n",
		hex.EncodeToString(rot.New.KeyID[:]),
		hex.EncodeToString(rot.Previous.KeyID[:]),
		formatUnixRFC3339(rot.New.CreatedAt),
		formatUnixRFC3339(rot.New.ActivateAt),
		formatOptionalUnixRFC3339(rot.Previous.VerifyUntil),
		base64.RawURLEncoding.EncodeToString(rot.New.PublicKey[:]),
	)
	cleanupDeletableRelayKeys(ctx, s, keyDir, nowUnix, stderr)
	return nil
}

func runRelayKeyRetire(ctx context.Context, args []string, stdout, stderr io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin relay-key retire", flag.ContinueOnError)
	var dbPath, keyDirPath, pepperPath, keyIDStr string
	var compromised, forceNoSigning bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&keyDirPath, "relay-key-dir", DefaultRelayKeyDir, "Root-only relay signing key directory outside the DB directory")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&keyIDStr, "key-id", "", "Canonical lowercase 16-hex relay signing key_id to retire")
	fs.BoolVar(&compromised, "compromised", false, "Mark key compromised (zero overlap; creates immediate replacement when retiring active key)")
	fs.BoolVar(&forceNoSigning, "force-no-signing", false, "Allow retiring the sole active signing key without --compromised")
	if err := cli.ParseFlagsQuietly(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRelayKeyUsage(stdout)
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	targetID, err := parseRelayKeyIDHex(keyIDStr)
	if err != nil {
		return err
	}
	if compromised && forceNoSigning {
		return fmt.Errorf("%w: --force-no-signing cannot be combined with --compromised", store.ErrInvalidInput)
	}
	if pepperPath != "" {
		if _, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath)); err != nil {
			return err
		}
	}
	keyDir, err := opts.OpenRelayKeyDir(keyDirPath, filepath.Dir(dbPath))
	if err != nil {
		return err
	}

	s, err := openExistingAdminStore(ctx, dbPath, opts.HostGuard)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	nowUnix := opts.Now().UTC().Unix()
	existing, err := listAllRelaySigningKeys(ctx, s)
	if err != nil {
		return err
	}
	var target *store.RelaySigningKey
	for i := range existing {
		if existing[i].KeyID == targetID {
			target = &existing[i]
			break
		}
	}
	if target == nil {
		return store.ErrNotFound
	}
	if target.CompromisedAt != nil || (target.RetiredAt != nil && !compromised) {
		return store.ErrInvalidTransition
	}

	selBefore := relaykey.Select(existing, nowUnix)
	isActive := selBefore.HasActive && selBefore.SigningKeyID == targetID
	needReplacement := compromised && isActive
	if compromised && countListedCompromisedRelayKeys(existing, nowUnix) >= store.MaxRelayCompromisedKeys {
		return store.ErrConflict
	}
	if !compromised && isActive && !forceNoSigning {
		return store.ErrConflict
	}
	if needReplacement && countAdvertisedRelaySigningKeysExcluding(existing, nowUnix, targetID) >= store.MaxRelaySigningKeys {
		return store.ErrConflict
	}

	targetHex := hex.EncodeToString(targetID[:])
	meta := map[string]any{
		"keyId": targetHex,
	}
	var replParams *store.CreateRelaySigningKeyParams
	var replID [relaykey.KeyIDSize]byte
	if needReplacement {
		// P2-04 section 14.2: write and sync replacement seed file before the DB transaction.
		replKey, id, genErr := keyDir.Generate()
		if genErr != nil {
			return genErr
		}
		replPub, ok := replKey.PublicKey()
		replKey.Zero()
		if !ok {
			removeNewKeyOrWarn(keyDir, id, stderr)
			return relaykey.ErrInvalidKey
		}
		replID = id
		replParams = &store.CreateRelaySigningKeyParams{
			KeyID:      id,
			PublicKey:  replPub,
			CreatedAt:  nowUnix,
			ActivateAt: nowUnix,
		}
		meta["reason"] = "compromise"
		meta["replacementKeyId"] = hex.EncodeToString(id[:])
	} else if compromised {
		meta["reason"] = "compromise"
	} else {
		meta["reason"] = "retire"
		meta["forceNoSigning"] = forceNoSigning
	}

	res, err := s.RetireAndReplaceRelaySigningKey(ctx, store.RetireAndReplaceRelaySigningKeyParams{
		KeyID:          targetID,
		NowUnix:        nowUnix,
		Compromised:    compromised,
		ForceNoSigning: forceNoSigning,
		Replacement:    replParams,
		Audit: store.AuditInput{
			Actor:        "host command: admin relay-key retire",
			Action:       store.AuditActionRelayKeyRetire,
			TargetType:   "relay_signing_key",
			Outcome:      "success",
			MetadataJSON: marshalAuditMeta(meta),
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		if needReplacement {
			removeUncommittedKeyOrWarn(ctx, s, keyDir, replID, stderr)
		}
		return fmt.Errorf("%w: %w", errRelayKeyCommitFailed, err)
	}

	state := "retired"
	if res.Retired.CompromisedAt != nil {
		state = "compromised"
	}
	if res.Replacement != nil {
		_, _ = fmt.Fprintf(stdout, "key_id=%s state=%s replacement_key_id=%s created_at=%s activate_at=%s verify_until=%s retired_at=%s compromised_at=%s public_key=%s replacement_public_key=%s\n",
			hex.EncodeToString(res.Retired.KeyID[:]),
			state,
			hex.EncodeToString(res.Replacement.KeyID[:]),
			formatUnixRFC3339(res.Retired.CreatedAt),
			formatUnixRFC3339(res.Retired.ActivateAt),
			formatOptionalUnixRFC3339(res.Retired.VerifyUntil),
			formatOptionalUnixRFC3339(res.Retired.RetiredAt),
			formatOptionalUnixRFC3339(res.Retired.CompromisedAt),
			base64.RawURLEncoding.EncodeToString(res.Retired.PublicKey[:]),
			base64.RawURLEncoding.EncodeToString(res.Replacement.PublicKey[:]),
		)
	} else {
		printRelayKeyLine(stdout, res.Retired, state)
	}
	cleanupDeletableRelayKeys(ctx, s, keyDir, nowUnix, stderr)
	return nil
}

func listAllRelaySigningKeys(ctx context.Context, repo store.Repository) ([]store.RelaySigningKey, error) {
	var out []store.RelaySigningKey
	var cursor string
	for {
		page, err := repo.ListRelaySigningKeys(ctx, store.PageRequest{
			Limit:  store.MaxPageLimit,
			Cursor: cursor,
		})
		if err != nil {
			return nil, err
		}
		if len(out)+len(page.Items) > maxListedRelaySigningKeys {
			return nil, store.ErrStorage
		}
		out = append(out, page.Items...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return out, nil
}

func cleanupDeletableRelayKeys(ctx context.Context, repo store.Repository, keyDir RelayKeyDir, nowUnix int64, stderr io.Writer) {
	allKeys, err := listAllRelaySigningKeys(ctx, repo)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", errRelayKeyCleanupFailed)
		return
	}
	sel := relaykey.Select(allKeys, nowUnix)
	warned := false
	for _, id := range sel.Deletable {
		if err := keyDir.Remove(id); err != nil {
			warned = true
		}
	}
	if warned {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", errRelayKeyCleanupFailed)
	}
}

func removeNewKeyOrWarn(keyDir RelayKeyDir, id [relaykey.KeyIDSize]byte, stderr io.Writer) {
	if err := keyDir.Remove(id); err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", errRelayKeyCleanupFailed)
	}
}

// removeUncommittedKeyOrWarn removes a new seed file only after a read confirms
// that no row names it. A failed commit call does not prove a rollback, and a
// row without its file would stop the controller at startup (P2-04 section 14.1).
func removeUncommittedKeyOrWarn(ctx context.Context, repo store.Repository, keyDir RelayKeyDir, id [relaykey.KeyIDSize]byte, stderr io.Writer) {
	// The caller's context may be the reason the commit failed.
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), relayKeyConfirmTimeout)
	defer cancel()
	keys, err := listAllRelaySigningKeys(readCtx, repo)
	if err != nil || slices.ContainsFunc(keys, func(k store.RelaySigningKey) bool { return k.KeyID == id }) {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", errRelayKeyFileKept)
		return
	}
	removeNewKeyOrWarn(keyDir, id, stderr)
}

func hasPendingRelaySigningKey(keys []store.RelaySigningKey, nowUnix int64) bool {
	for _, k := range keys {
		if k.RetiredAt == nil && k.CompromisedAt == nil && k.ActivateAt > nowUnix && (k.VerifyUntil == nil || *k.VerifyUntil > nowUnix) {
			return true
		}
	}
	return false
}

func countAdvertisedRelaySigningKeys(keys []store.RelaySigningKey, nowUnix int64) int {
	n := 0
	for _, k := range keys {
		if k.RetiredAt == nil && (k.VerifyUntil == nil || *k.VerifyUntil > nowUnix) {
			n++
		}
	}
	return n
}

func countAdvertisedRelaySigningKeysExcluding(keys []store.RelaySigningKey, nowUnix int64, exclude [relaykey.KeyIDSize]byte) int {
	n := 0
	for _, k := range keys {
		if k.KeyID != exclude && k.RetiredAt == nil && (k.VerifyUntil == nil || *k.VerifyUntil > nowUnix) {
			n++
		}
	}
	return n
}

func countListedCompromisedRelayKeys(keys []store.RelaySigningKey, nowUnix int64) int {
	cutoff := nowUnix - store.RelayCompromisedKeyRetentionSeconds
	n := 0
	for _, k := range keys {
		if k.CompromisedAt != nil && *k.CompromisedAt > cutoff {
			n++
		}
	}
	return n
}

func relaySigningKeyState(k *store.RelaySigningKey, sel relaykey.Selection, nowUnix int64) string {
	switch {
	case k.CompromisedAt != nil:
		return "compromised"
	case k.RetiredAt != nil:
		return "retired"
	case k.VerifyUntil != nil && nowUnix >= *k.VerifyUntil:
		return "expired"
	case k.ActivateAt > nowUnix:
		return "pending"
	case sel.HasActive && sel.SigningKeyID == k.KeyID:
		return "active"
	default:
		return "verify-only"
	}
}

func parseRelayKeyIDHex(raw string) ([relaykey.KeyIDSize]byte, error) {
	if len(raw) != relaykey.KeyIDHexLength {
		return [relaykey.KeyIDSize]byte{}, fmt.Errorf("%w: invalid --key-id", store.ErrInvalidInput)
	}
	id, ok := relaykey.ParseFileName(raw + relaykey.FileSuffix)
	if !ok {
		return [relaykey.KeyIDSize]byte{}, fmt.Errorf("%w: invalid --key-id", store.ErrInvalidInput)
	}
	return id, nil
}

func printRelayKeyLine(w io.Writer, k *store.RelaySigningKey, state string) {
	_, _ = fmt.Fprintf(w, "key_id=%s state=%s created_at=%s activate_at=%s verify_until=%s retired_at=%s compromised_at=%s public_key=%s\n",
		hex.EncodeToString(k.KeyID[:]),
		state,
		formatUnixRFC3339(k.CreatedAt),
		formatUnixRFC3339(k.ActivateAt),
		formatOptionalUnixRFC3339(k.VerifyUntil),
		formatOptionalUnixRFC3339(k.RetiredAt),
		formatOptionalUnixRFC3339(k.CompromisedAt),
		base64.RawURLEncoding.EncodeToString(k.PublicKey[:]),
	)
}

func formatUnixRFC3339(ts int64) string {
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func formatOptionalUnixRFC3339(ts *int64) string {
	if ts == nil {
		return "none"
	}
	return formatUnixRFC3339(*ts)
}
