package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/backup"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/relayissue"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/dnsconf"
	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/preauthkey"
)

const (
	// DefaultDBPath is the default Linux controller database location.
	DefaultDBPath = "/var/lib/zedhub/controller/controller.db"
	// DefaultListenAddr is the private HTTPS origin listener address behind Cloudflare Tunnel (ADR-039, initial value).
	DefaultListenAddr = "127.0.0.1:8443"
	// DefaultNodeKeyLifetime is the default node-key expiry (180 days, initial value, ADR-006).
	DefaultNodeKeyLifetime = time.Duration(store.DefaultNodeKeyLifetimeSeconds) * time.Second

	maxNetworkNameLen = store.MaxNameLen
	commandName       = "zedhub-controller"
)

// Numeric process exit categories for zedhub-controller (P1-03, ADR-069, ADR-070, ADR-075, ADR-080).
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitDenied   = 3
	ExitConflict = 4
	ExitSchema   = 5
	ExitBusy     = 6
	ExitNotFound = 7
)

// Options configures admin execution; production entrypoints pass empty Options
// so the platform-native root-only HostGuard is always enforced.
type Options struct {
	HostGuard        HostGuard
	OpenRelayKeyDir  func(keyDir, dbDir string) (RelayKeyDir, error)
	ReadPasswordFile func(path string) ([]byte, error)
	Stdin            io.Reader
	Now              func() time.Time
	LocalPrefixes    func() ([]netip.Prefix, error)
	NewID            func() (store.ID, error)
}

func (o Options) resolve() Options {
	if o.HostGuard == nil {
		o.HostGuard = newDefaultHostGuard()
	}
	if o.OpenRelayKeyDir == nil {
		o.OpenRelayKeyDir = func(keyDir, dbDir string) (RelayKeyDir, error) {
			return relaykey.Open(keyDir, dbDir)
		}
	}
	if o.ReadPasswordFile == nil {
		o.ReadPasswordFile = readPasswordFile
	}
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.LocalPrefixes == nil {
		o.LocalPrefixes = ipam.LocalInterfacePrefixes
	}
	if o.NewID == nil {
		o.NewID = store.NewID
	}
	return o
}

// Run executes zedhub-controller with the production root-only HostGuard.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, version string) int {
	return RunWithOptions(ctx, args, stdout, stderr, version, Options{})
}

// RunWithOptions executes zedhub-controller with caller-supplied options (for tests).
func RunWithOptions(ctx context.Context, args []string, stdout, stderr io.Writer, version string, opts Options) int {
	opts = opts.resolve()
	out := &adminOutput{dst: stdout}
	if len(args) == 0 || isHelpArg(args[0]) {
		printRootUsage(out)
		return handleExitError(out.err, stderr)
	}

	switch args[0] {
	case "-version", "--version":
		if _, err := fmt.Fprintf(out, "%s %s\n", commandName, version); err != nil {
			return ExitError
		}
		return ExitOK
	case "admin":
		err := runAdmin(ctx, args[1:], out, stderr, opts)
		if err == nil || errors.Is(err, flag.ErrHelp) {
			err = out.err
		}
		return handleExitError(err, stderr)
	case "serve":
		err := runServe(ctx, args[1:], stdout, stderr, opts)
		return handleExitError(err, stderr)
	default:
		if strings.HasPrefix(args[0], "-") {
			return handleExitError(cli.ErrInvalidFlag, stderr)
		}
		return handleExitError(fmt.Errorf("%w: unknown subcommand", cli.ErrInvalidFlag), stderr)
	}
}

type adminOutput struct {
	dst io.Writer
	err error
}

func (w *adminOutput) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.dst.Write(p)
	if err != nil || n != len(p) {
		w.err = io.ErrShortWrite
		return n, w.err
	}
	return n, nil
}

func printRootUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, "Usage: %s [flags]\n", commandName)
	_, _ = fmt.Fprintf(w, "       %s admin <bootstrap|backup|restore|network|tag|dns|preauth-key|node|grant|relay|relay-key|relay-revoke|user|session|api-token> ...\n", commandName)
	_, _ = fmt.Fprintf(w, "       %s serve [flags]\n\n", commandName)
	_, _ = fmt.Fprintln(w, "Flags:")
	_, _ = fmt.Fprintln(w, "  -help\n    \tPrint help and exit")
	_, _ = fmt.Fprintln(w, "  -version\n    \tPrint version and exit")
}

func handleExitError(err error, stderr io.Writer) int {
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	code := exitCodeForError(err)
	// AB-21: never echo raw untrusted inputs or secrets in CLI stderr.
	_, _ = fmt.Fprintf(stderr, "error: %s\n", safeExitMessage(err))
	return code
}

// AB-21: only known sentinel text crosses the CLI diagnostic boundary.
func safeExitMessage(err error) string {
	for _, known := range []error{
		errRelayKeyCommitFailed,
		errBackupKeyFile, errBackupSource, errBackupDir, errRestoreChoice, errRestoreInput, errRestoreResume, errRestoreStopped,
		backup.ErrInvalidRecipients, backup.ErrInvalidIdentities, backup.ErrKeyFileTooLarge, backup.ErrWrongIdentity,
		backup.ErrDamagedBackup, backup.ErrTooLarge, backup.ErrInvalidKeep, backup.ErrBackupExists,
		backup.ErrBeforeRestoreExists, backup.ErrNoRestoreMarker, backup.ErrInvalidMarker, backup.ErrCandidateMissing,
		store.ErrDatabaseInUse, store.ErrRestoreIncomplete,
		errNotBootstrapped, errOwnerExists, errPasswordInput, errPasswordTooLarge, errPasswordFile,
		ErrUnsupportedPlatform, ErrPermissionDenied, ErrUnsafeDBStorage,
		pepper.ErrUnsupportedPlatform, pepper.ErrInvalidFile, pepper.ErrInvalidConfig,
		relaykey.ErrUnsupportedPlatform, relaykey.ErrInvalidConfig, relaykey.ErrInvalidDir,
		relaykey.ErrInvalidFile, relaykey.ErrInvalidName, relaykey.ErrInvalidKey,
		relaykey.ErrKeyIDMismatch, relaykey.ErrKeyExists, relaykey.ErrNotFound,
		relaykey.ErrMarshalDenied, relaykey.ErrIO,
		password.ErrBusy, password.ErrPolicy,
		store.ErrBusy, store.ErrSchemaUninitialized, store.ErrSchemaTooOld,
		store.ErrDirtyMigration, store.ErrSchemaTooNew, store.ErrAlreadyBootstrapped,
		store.ErrLastOwner, store.ErrUnknownTag, store.ErrTagInUse, store.ErrTagLimit, store.ErrNodeTagged,
		store.ErrJoinRequestLimit, store.ErrMachineKeyUsed,
		store.ErrNotDNSLabel, dnsconf.ErrRouteConflict,
		dnsconf.ErrInvalidBaseDomain, dnsconf.ErrInvalidRoute, dnsconf.ErrTooManyRoutes,
		store.ErrConflict, store.ErrInvalidTransition, store.ErrForeignKey,
		store.ErrPoolExhausted, store.ErrPolicyActive, store.ErrNotFound, cli.ErrInvalidFlag,
		store.ErrInvalidInput, store.ErrApprovalUnsupported, preauthkey.ErrInvalid,
		ipam.ErrInvalidIPv4Prefix, ipam.ErrInvalidIPv6Prefix, errULACollectionLimit,
	} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "controller operation failed"
}

func exitCodeForError(err error) int {
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, ErrUnsupportedPlatform),
		errors.Is(err, ErrPermissionDenied),
		errors.Is(err, ErrUnsafeDBStorage),
		errors.Is(err, pepper.ErrUnsupportedPlatform),
		errors.Is(err, pepper.ErrInvalidFile),
		errors.Is(err, pepper.ErrInvalidConfig),
		errors.Is(err, relaykey.ErrUnsupportedPlatform),
		errors.Is(err, relaykey.ErrInvalidConfig),
		errors.Is(err, relaykey.ErrInvalidDir),
		errors.Is(err, relaykey.ErrInvalidFile),
		errors.Is(err, errPasswordFile),
		errors.Is(err, errBackupKeyFile),
		errors.Is(err, errBackupDir):
		return ExitDenied
	case errors.Is(err, store.ErrBusy),
		errors.Is(err, store.ErrDatabaseInUse),
		errors.Is(err, password.ErrBusy):
		return ExitBusy
	case errors.Is(err, store.ErrSchemaUninitialized),
		errors.Is(err, store.ErrSchemaTooOld),
		errors.Is(err, store.ErrDirtyMigration),
		errors.Is(err, store.ErrSchemaTooNew):
		return ExitSchema
	case errors.Is(err, store.ErrAlreadyBootstrapped),
		errors.Is(err, errNotBootstrapped),
		errors.Is(err, errRestoreStopped),
		errors.Is(err, store.ErrRestoreIncomplete),
		errors.Is(err, backup.ErrBackupExists),
		errors.Is(err, backup.ErrBeforeRestoreExists),
		errors.Is(err, errOwnerExists),
		errors.Is(err, store.ErrLastOwner),
		errors.Is(err, store.ErrTagInUse),
		errors.Is(err, store.ErrTagLimit),
		errors.Is(err, store.ErrNodeTagged),
		errors.Is(err, store.ErrJoinRequestLimit),
		errors.Is(err, store.ErrMachineKeyUsed),
		errors.Is(err, store.ErrNotDNSLabel),
		errors.Is(err, dnsconf.ErrRouteConflict),
		errors.Is(err, store.ErrConflict),
		errors.Is(err, store.ErrInvalidTransition),
		errors.Is(err, store.ErrForeignKey),
		errors.Is(err, store.ErrPoolExhausted),
		errors.Is(err, store.ErrPolicyActive),
		errors.Is(err, relaykey.ErrKeyExists):
		return ExitConflict
	case errors.Is(err, store.ErrNotFound),
		errors.Is(err, backup.ErrNoRestoreMarker),
		errors.Is(err, relaykey.ErrNotFound):
		return ExitNotFound
	case errors.Is(err, cli.ErrInvalidFlag),
		errors.Is(err, errBackupSource),
		errors.Is(err, errRestoreChoice),
		errors.Is(err, errRestoreInput),
		errors.Is(err, errRestoreResume),
		errors.Is(err, backup.ErrInvalidRecipients),
		errors.Is(err, backup.ErrInvalidIdentities),
		errors.Is(err, backup.ErrKeyFileTooLarge),
		errors.Is(err, backup.ErrWrongIdentity),
		errors.Is(err, backup.ErrInvalidKeep),
		errors.Is(err, errPasswordInput),
		errors.Is(err, errPasswordTooLarge),
		errors.Is(err, password.ErrPolicy),
		errors.Is(err, store.ErrUnknownTag),
		errors.Is(err, dnsconf.ErrInvalidBaseDomain),
		errors.Is(err, dnsconf.ErrInvalidRoute),
		errors.Is(err, dnsconf.ErrTooManyRoutes),
		errors.Is(err, store.ErrInvalidInput),
		errors.Is(err, store.ErrApprovalUnsupported),
		errors.Is(err, preauthkey.ErrInvalid),
		errors.Is(err, ipam.ErrInvalidIPv4Prefix),
		errors.Is(err, ipam.ErrInvalidIPv6Prefix),
		errors.Is(err, relaykey.ErrInvalidName):
		return ExitUsage
	default:
		return ExitError
	}
}

func runAdmin(ctx context.Context, args []string, stdout, stderr io.Writer, opts Options) error {
	// ADR-070, ADR-075: enforce effective UID 0 (and Linux platform) before any DB access.
	if err := opts.HostGuard.CheckAdminPrivilege(); err != nil {
		return err
	}
	if len(args) == 0 || isHelpArg(args[0]) {
		printAdminUsage(stdout)
		return nil
	}
	switch args[0] {
	case "bootstrap":
		return runAdminBootstrap(ctx, args[1:], stdout, opts)
	case "backup":
		return runAdminBackup(ctx, args[1:], stdout, opts)
	case "restore":
		return runAdminRestore(ctx, args[1:], stdout, opts)
	case "network":
		return runAdminNetwork(ctx, args[1:], stdout, opts)
	case "tag":
		return runAdminTag(ctx, args[1:], stdout, opts)
	case "dns":
		return runAdminDNS(ctx, args[1:], stdout, opts)
	case "preauth-key":
		return runAdminPreAuthKey(ctx, args[1:], stdout, opts)
	case "node":
		return runAdminNode(ctx, args[1:], stdout, opts)
	case "grant":
		return runAdminGrant(ctx, args[1:], stdout, opts)
	case "relay":
		return runAdminRelay(ctx, args[1:], stdout, opts)
	case "relay-key":
		return runAdminRelayKey(ctx, args[1:], stdout, stderr, opts)
	case "relay-revoke":
		return runAdminRelayRevoke(ctx, args[1:], stdout, opts)
	case "user":
		return runAdminUser(ctx, args[1:], stdout, opts)
	case "session":
		return runAdminSession(ctx, args[1:], stdout, opts)
	case "api-token":
		return runAdminAPIToken(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown admin subcommand", cli.ErrInvalidFlag)
	}
}

func printAdminUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: zedhub-controller admin <bootstrap|backup|restore|network|tag|dns|preauth-key|node|grant|relay|relay-key|relay-revoke|user|session|api-token> ...")
	_, _ = fmt.Fprintln(w, "\nSubcommands:")
	_, _ = fmt.Fprintln(w, "  bootstrap             One-time controller installation bootstrap")
	_, _ = fmt.Fprintln(w, "  backup                Write an encrypted backup of the controller database")
	_, _ = fmt.Fprintln(w, "  restore               Check or restore a backup: --from FILE --identity-file FILE|- <--check|--yes>, or --resume")
	_, _ = fmt.Fprintln(w, "  network create        Create a new network")
	_, _ = fmt.Fprintln(w, "  network list          List networks")
	_, _ = fmt.Fprintln(w, "  network get           Inspect a network (alias: inspect)")
	_, _ = fmt.Fprintln(w, "  network update        Update network settings")
	_, _ = fmt.Fprintln(w, "  network delete        Delete an empty network")
	_, _ = fmt.Fprintln(w, "  tag create            Create a tag: <name> --network N")
	_, _ = fmt.Fprintln(w, "  tag list              List tags in --network N")
	_, _ = fmt.Fprintln(w, "  tag rename            Rename a tag: <id|name> --name NEW --network N")
	_, _ = fmt.Fprintln(w, "  tag delete            Delete an unused tag: <id|name> --network N")
	_, _ = fmt.Fprintln(w, "  dns get               Show internal DNS settings for --network N")
	_, _ = fmt.Fprintln(w, "  dns set               Configure internal DNS for --network N [--enable|--disable] [--route domain=server[,server...]]... [--clear-routes]")
	_, _ = fmt.Fprintln(w, "  dns get-base-domain   Show the installation DNS base domain")
	_, _ = fmt.Fprintln(w, "  dns set-base-domain   Set the installation DNS base domain: --domain <domain>")
	_, _ = fmt.Fprintln(w, "  preauth-key create    Issue a one-shot or reusable pre-auth key (<= 24h) [--tags a,b]")
	_, _ = fmt.Fprintln(w, "  preauth-key list      List pre-auth key metadata")
	_, _ = fmt.Fprintln(w, "  preauth-key revoke    Revoke an active pre-auth key")
	_, _ = fmt.Fprintln(w, "  node list             List nodes in a network")
	_, _ = fmt.Fprintln(w, "  node pending          List join requests waiting for approval in --network N")
	_, _ = fmt.Fprintln(w, "  node approve          Approve a pending join request: <request-id> --network N [--tags a,b]")
	_, _ = fmt.Fprintln(w, "  node reject           Reject an open join request: <request-id> --network N")
	_, _ = fmt.Fprintln(w, "  node get              Inspect a node (alias: inspect)")
	_, _ = fmt.Fprintln(w, "  node rename           Rename a non-removed node")
	_, _ = fmt.Fprintln(w, `  node tag              Replace tags: <node-id> --network N --tags a,b (use --tags "" to clear; adding tags removes the owner)`)
	_, _ = fmt.Fprintln(w, "  node set-owner        Assign an unowned, untagged node: <node-id> --user <id|name> --network N")
	_, _ = fmt.Fprintln(w, "  node expire           Expire the node key: <node-id> --network N")
	_, _ = fmt.Fprintln(w, "  node set-endpoint     Set or clear a node numeric UDP endpoint")
	_, _ = fmt.Fprintln(w, "  node disable          Disable a node")
	_, _ = fmt.Fprintln(w, "  node enable           Enable a disabled node with an unexpired key")
	_, _ = fmt.Fprintln(w, "  node remove           Permanently tombstone and remove a node")
	_, _ = fmt.Fprintln(w, "  grant create          Grant directed ICMP/ICMPv6 echo initiation")
	_, _ = fmt.Fprintln(w, "  grant list            List directed echo grants in a network")
	_, _ = fmt.Fprintln(w, "  grant revoke          Revoke a directed echo grant")
	_, _ = fmt.Fprintln(w, "  relay add             Register an enabled relay")
	_, _ = fmt.Fprintln(w, "  relay list            List relays")
	_, _ = fmt.Fprintln(w, "  relay get             Inspect a relay (alias: inspect)")
	_, _ = fmt.Fprintln(w, "  relay update          Update relay settings")
	_, _ = fmt.Fprintln(w, "  relay enable          Enable a disabled relay")
	_, _ = fmt.Fprintln(w, "  relay disable         Disable an enabled relay")
	_, _ = fmt.Fprintln(w, "  relay remove          Permanently tombstone and remove a relay")
	_, _ = fmt.Fprintln(w, "  relay-key status      List relay signing key metadata and states")
	_, _ = fmt.Fprintln(w, "  relay-key generate    Generate and activate the first relay signing key")
	_, _ = fmt.Fprintln(w, "  relay-key rotate      Generate a pending replacement relay signing key")
	_, _ = fmt.Fprintln(w, "  relay-key retire      Retire or mark compromised a relay signing key")
	_, _ = fmt.Fprintln(w, "  relay-revoke add      Revoke existing relay tokens for a node (node stays active; new tokens allowed)")
	_, _ = fmt.Fprintln(w, "  relay-revoke list     List unexpired relay token revocations")
	_, _ = fmt.Fprintln(w, "  user create-owner     Create the first owner account after admin bootstrap")
	_, _ = fmt.Fprintln(w, "  user create           Create a local account")
	_, _ = fmt.Fprintln(w, "  user list             List non-deleted local accounts")
	_, _ = fmt.Fprintln(w, "  user reset-password   Replace an account password and revoke all sessions")
	_, _ = fmt.Fprintln(w, "  user reset-totp       Remove TOTP and recovery codes and revoke all sessions")
	_, _ = fmt.Fprintln(w, "  user unlock           Clear login throttle and lockout state")
	_, _ = fmt.Fprintln(w, "  user disable          Disable an account and revoke all sessions")
	_, _ = fmt.Fprintln(w, "  user enable           Enable a disabled account")
	_, _ = fmt.Fprintln(w, "  user delete           Permanently tombstone an account and revoke all sessions")
	_, _ = fmt.Fprintln(w, "  user revoke-sessions  End all sessions and API tokens of an account")
	_, _ = fmt.Fprintln(w, "  session revoke-all    End every browser session across all users (--yes to apply)")
	_, _ = fmt.Fprintln(w, "  api-token list        List API token metadata without secrets")
	_, _ = fmt.Fprintln(w, "  api-token revoke      Revoke one API token by ID")
	_, _ = fmt.Fprintln(w, "  api-token revoke-all  Revoke every unrevoked API token (--yes to apply)")
}

// parseFlags prints the options of one command when --help asks for them.
func parseFlags(fs *flag.FlagSet, args []string, stdout io.Writer) error {
	err := cli.ParseFlagsQuietly(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintf(stdout, "Usage of %s %s:\n", commandName, fs.Name())
		fs.SetOutput(stdout)
		fs.PrintDefaults()
	}
	return err
}

func runAdminBootstrap(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin bootstrap", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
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

	instID, err := opts.NewID()
	if err != nil {
		return fmt.Errorf("generate installation id: %w", store.ErrStorage)
	}
	nowUnix := opts.Now().UTC().Unix()
	inst, err := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin bootstrap",
			Action:       store.AuditActionSystemBootstrap,
			TargetType:   "installation",
			TargetID:     &instID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "installation_id=%s bootstrapped_at=%s\n",
		inst.InstallationID.String(),
		time.Unix(inst.BootstrappedAt, 0).UTC().Format(time.RFC3339),
	)
	return nil
}

func runAdminNetwork(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printAdminUsage(stdout)
		return nil
	}
	switch args[0] {
	case "create":
		return runNetworkCreate(ctx, args[1:], stdout, opts)
	case "list":
		return runNetworkList(ctx, args[1:], stdout, opts)
	case "get", "inspect":
		return runNetworkGet(ctx, args[1:], stdout, opts)
	case "update":
		return runNetworkUpdate(ctx, args[1:], stdout, opts)
	case "delete":
		return runNetworkDelete(ctx, args[1:], stdout, opts)
	default:
		return fmt.Errorf("%w: unknown network subcommand", cli.ErrInvalidFlag)
	}
}

func runNetworkCreate(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin network create", flag.ContinueOnError)
	var dbPath, pepperPath, name, ipv4Prefix, keyExpiryStr string
	var requireApproval bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&name, "name", "", "Unique network name")
	fs.StringVar(&ipv4Prefix, "ipv4-prefix", "", "Explicit IPv4 CIDR prefix (/16 to /26)")
	fs.StringVar(&keyExpiryStr, "key-expiry", "180d", "Node key lifetime (e.g. 180d or 4320h)")
	fs.BoolVar(&requireApproval, "require-approval", false, "Require manual approval for new devices")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if err := validateNetworkName(name); err != nil {
		return err
	}
	prefixInfo, err := ipam.ValidateIPv4Prefix(ipv4Prefix)
	if err != nil {
		return err
	}
	lifetime, err := cli.ParseDuration(keyExpiryStr)
	if err != nil {
		return fmt.Errorf("%w: invalid key-expiry", store.ErrInvalidInput)
	}
	lifetimeS := int64(lifetime / time.Second)
	if lifetimeS <= 0 {
		return fmt.Errorf("%w: key-expiry must be positive", store.ErrInvalidInput)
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

	existingULAs, err := collectAllULAPrefixes(ctx, s)
	if err != nil {
		return err
	}
	ulaPrefix, err := ipam.GenerateULA48(existingULAs)
	if err != nil {
		return err
	}
	netID, err := opts.NewID()
	if err != nil {
		return fmt.Errorf("generate network id: %w", store.ErrStorage)
	}
	nowUnix := opts.Now().UTC().Unix()
	metaJSON := marshalAuditMeta(map[string]any{
		"ipv4Prefix":       prefixInfo.Canonical,
		"ipv6UlaPrefix":    ulaPrefix,
		"requireApproval":  requireApproval,
		"nodeKeyLifetimeS": lifetimeS,
	})

	created, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             name,
		IPv4Prefix:       prefixInfo.Canonical,
		IPv6ULAPrefix:    ulaPrefix,
		RequireApproval:  requireApproval,
		NodeKeyLifetimeS: lifetimeS,
		NowUnix:          nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin network create",
			Action:       store.AuditActionNetworkCreate,
			TargetType:   "network",
			TargetID:     &netID,
			Outcome:      "success",
			MetadataJSON: metaJSON,
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "id=%s name=%s ipv4_prefix=%s ipv6_ula_prefix=%s require_approval=%t key_expiry_s=%d policy_revision=%d\n",
		created.NetworkID.String(), created.Name, created.IPv4Prefix, created.IPv6ULAPrefix, created.RequireApproval, created.NodeKeyLifetimeS, created.PolicyRevision)
	if prefixInfo.Advisory != "" {
		_, _ = fmt.Fprintln(stdout, prefixInfo.Advisory)
	}
	if locals, lErr := opts.LocalPrefixes(); lErr == nil {
		for _, w := range ipam.DetectHostRouteOverlaps(created.IPv4Prefix, created.IPv6ULAPrefix, locals) {
			_, _ = fmt.Fprintln(stdout, w)
		}
	}
	return nil
}

func runNetworkList(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin network list", flag.ContinueOnError)
	var dbPath, pepperPath, cursor string
	var limit int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.IntVar(&limit, "limit", store.DefaultPageLimit, "Maximum networks per page (1..200)")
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

	page, err := s.ListNetworks(ctx, store.PageRequest{Limit: limit, Cursor: cursor})
	if err != nil {
		return err
	}
	for _, n := range page.Items {
		counts, cErr := s.CountNetworkNodes(ctx, n.NetworkID)
		if cErr != nil {
			return cErr
		}
		_, _ = fmt.Fprintf(stdout, "id=%s name=%s ipv4_prefix=%s ipv6_ula_prefix=%s nodes=%d policy_revision=%d\n",
			n.NetworkID.String(), n.Name, n.IPv4Prefix, n.IPv6ULAPrefix, counts.Total, n.PolicyRevision)
	}
	if page.NextCursor != "" {
		_, _ = fmt.Fprintf(stdout, "next_cursor=%s\n", page.NextCursor)
	}
	return nil
}

func runNetworkGet(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin network get", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := parseFlags(fs, remaining, stdout); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: network id or name is required", cli.ErrInvalidFlag)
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

	n, err := resolveNetwork(ctx, s, target)
	if err != nil {
		return err
	}
	counts, err := s.CountNetworkNodes(ctx, n.NetworkID)
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "id=%s name=%s ipv4_prefix=%s ipv6_ula_prefix=%s require_approval=%t key_expiry_s=%d policy_revision=%d created_at=%s updated_at=%s nodes_total=%d nodes_active=%d nodes_disabled=%d nodes_expired=%d nodes_removed=%d\n",
		n.NetworkID.String(), n.Name, n.IPv4Prefix, n.IPv6ULAPrefix, n.RequireApproval, n.NodeKeyLifetimeS, n.PolicyRevision,
		time.Unix(n.CreatedAt, 0).UTC().Format(time.RFC3339),
		time.Unix(n.UpdatedAt, 0).UTC().Format(time.RFC3339),
		counts.Total, counts.Active, counts.Disabled, counts.Expired, counts.Removed,
	)
	if info, vErr := ipam.ValidateIPv4Prefix(n.IPv4Prefix); vErr == nil && info.Advisory != "" {
		_, _ = fmt.Fprintln(stdout, info.Advisory)
	}
	if locals, lErr := opts.LocalPrefixes(); lErr == nil {
		for _, w := range ipam.DetectHostRouteOverlaps(n.IPv4Prefix, n.IPv6ULAPrefix, locals) {
			_, _ = fmt.Fprintln(stdout, w)
		}
	}
	return nil
}

func runNetworkUpdate(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin network update", flag.ContinueOnError)
	var dbPath, pepperPath, newName, newIPv4, newExpiryStr string
	var requireApproval bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	fs.StringVar(&newName, "name", "", "Updated network name")
	fs.StringVar(&newIPv4, "ipv4-prefix", "", "Updated IPv4 CIDR prefix (only when network has no node history)")
	fs.StringVar(&newExpiryStr, "key-expiry", "", "Updated node key lifetime")
	fs.BoolVar(&requireApproval, "require-approval", false, "Require manual approval for new devices (true or false)")
	if err := parseFlags(fs, remaining, stdout); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: network id or name is required", cli.ErrInvalidFlag)
		}
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	var reqApprovalPtr *bool
	if visitedFlags(fs)["require-approval"] {
		reqApprovalPtr = &requireApproval
	}
	if newName == "" && newIPv4 == "" && newExpiryStr == "" && reqApprovalPtr == nil {
		return fmt.Errorf("%w: at least one update flag is required", store.ErrInvalidInput)
	}
	if newName != "" {
		if err := validateNetworkName(newName); err != nil {
			return err
		}
	}
	var newPrefixInfo ipam.IPv4PrefixInfo
	if newIPv4 != "" {
		var err error
		newPrefixInfo, err = ipam.ValidateIPv4Prefix(newIPv4)
		if err != nil {
			return err
		}
	}
	var newLifetimeS int64
	if newExpiryStr != "" {
		d, err := cli.ParseDuration(newExpiryStr)
		if err != nil {
			return fmt.Errorf("%w: invalid key-expiry", store.ErrInvalidInput)
		}
		newLifetimeS = int64(d / time.Second)
		if newLifetimeS <= 0 {
			return fmt.Errorf("%w: key-expiry must be positive", store.ErrInvalidInput)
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

	existing, err := resolveNetwork(ctx, s, target)
	if err != nil {
		return err
	}
	nameToUse := existing.Name
	if newName != "" {
		nameToUse = newName
	}
	prefixToUse := existing.IPv4Prefix
	if newIPv4 != "" {
		prefixToUse = newPrefixInfo.Canonical
	}
	lifetimeToUse := existing.NodeKeyLifetimeS
	if newLifetimeS > 0 {
		lifetimeToUse = newLifetimeS
	}
	nowUnix := opts.Now().UTC().Unix()
	expectedUpdated := existing.UpdatedAt
	netID := existing.NetworkID
	metaJSON := marshalAuditMeta(map[string]any{
		"ipv4Prefix":       prefixToUse,
		"nodeKeyLifetimeS": lifetimeToUse,
	})

	updated, err := s.UpdateNetwork(ctx, store.UpdateNetworkParams{
		NetworkID:         netID,
		Name:              nameToUse,
		IPv4Prefix:        prefixToUse,
		RequireApproval:   reqApprovalPtr,
		NodeKeyLifetimeS:  lifetimeToUse,
		ExpectedUpdatedAt: &expectedUpdated,
		NowUnix:           nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin network update",
			Action:       store.AuditActionNetworkUpdate,
			TargetType:   "network",
			TargetID:     &netID,
			Outcome:      "success",
			MetadataJSON: metaJSON,
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "id=%s name=%s ipv4_prefix=%s ipv6_ula_prefix=%s require_approval=%t key_expiry_s=%d updated_at=%s\n",
		updated.NetworkID.String(), updated.Name, updated.IPv4Prefix, updated.IPv6ULAPrefix, updated.RequireApproval, updated.NodeKeyLifetimeS,
		time.Unix(updated.UpdatedAt, 0).UTC().Format(time.RFC3339),
	)
	if info, vErr := ipam.ValidateIPv4Prefix(updated.IPv4Prefix); vErr == nil && info.Advisory != "" {
		_, _ = fmt.Fprintln(stdout, info.Advisory)
	}
	if locals, lErr := opts.LocalPrefixes(); lErr == nil {
		for _, w := range ipam.DetectHostRouteOverlaps(updated.IPv4Prefix, updated.IPv6ULAPrefix, locals) {
			_, _ = fmt.Fprintln(stdout, w)
		}
	}
	return nil
}

func runNetworkDelete(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	target, remaining := extractLeadingTarget(args)
	fs := flag.NewFlagSet("admin network delete", flag.ContinueOnError)
	var dbPath, pepperPath string
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Optional path to 32-byte pepper file to validate")
	if err := parseFlags(fs, remaining, stdout); err != nil {
		return err
	}
	if target == "" {
		if fs.NArg() != 1 {
			return fmt.Errorf("%w: network id or name is required", cli.ErrInvalidFlag)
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

	existing, err := resolveNetwork(ctx, s, target)
	if err != nil {
		return err
	}
	nowUnix := opts.Now().UTC().Unix()
	netID := existing.NetworkID
	if err := s.DeleteNetwork(ctx, store.DeleteNetworkParams{
		NetworkID: netID,
		Audit: store.AuditInput{
			Actor:        "host command: admin network delete",
			Action:       store.AuditActionNetworkDelete,
			TargetType:   "network",
			TargetID:     &netID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "deleted network %s\n", netID.String())
	return nil
}

// runServe validates host permissions, pepper custody (ADR-076), applies forward SQLite
// migrations (ADR-080), and starts the TLS 1.3 HTTP/2 controller transport boundary
// (gRPC challenge handler when configured, per-node netmaps and the ADR-070 outbox
// poller, /healthz, and denied /api/v1/*).
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer, opts Options) (runErr error) {
	events := serve.NewEventLogger(stderr)
	runtimeOwnsEvents := false
	defer func() {
		// AB-21: host/configuration failures precede serve.Run, which owns all
		// later events. Help is not a startup attempt; never log it as failure.
		if !runtimeOwnsEvents && runErr != nil && !errors.Is(runErr, flag.ErrHelp) {
			events.Start(runErr)
		}
	}()
	if err := opts.HostGuard.CheckAdminPrivilege(); err != nil {
		return err
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var dbPath, pepperPath, tlsCertPath, tlsKeyPath, listenAddr, controllerID, relayKeyDir, totpKeyPath, publicOrigin, metricsListen string
	var originClientCA, allowedCIDRsCSV, sourceAttrStr string
	var originMTLS, mandatoryTunnel, cloudflareOverwritesIP bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&pepperPath, "pepper-file", "", "Path to 32-byte root-only pepper file (required)")
	fs.StringVar(&tlsCertPath, "tls-cert", "", "Path to controller TLS server certificate (required)")
	fs.StringVar(&tlsKeyPath, "tls-key", "", "Path to controller TLS server private key (required)")
	fs.StringVar(&listenAddr, "listen", DefaultListenAddr, "HTTPS origin listen address")
	fs.StringVar(&controllerID, "controller-id", "", "Canonical controller host identifier for ADR-054 challenge transcripts")
	fs.BoolVar(&originMTLS, "origin-mtls", false, "Require client certificate verification on origin listener (ADR-049)")
	fs.StringVar(&originClientCA, "origin-client-ca", "", "PEM CA pool for origin mTLS client certificates")
	fs.StringVar(&allowedCIDRsCSV, "allowed-tunnel-cidr", "", "Comma-separated allowed tunnel client CIDRs (ADR-049)")
	fs.BoolVar(&mandatoryTunnel, "mandatory-tunnel", false, "Enforce tunnel-only origin deployment posture (ADR-084)")
	fs.BoolVar(&cloudflareOverwritesIP, "cloudflare-overwrites-ip", false, "Acknowledge Cloudflare Tunnel overwrites source TCP IP (ADR-084)")
	fs.StringVar(&sourceAttrStr, "source-attribution", "none", "Pre-auth IP attribution mode: none|direct-tcp (ADR-060)")
	fs.StringVar(&relayKeyDir, "relay-key-dir", "", "Relay signing key directory; when empty, no relay tokens are issued")
	fs.StringVar(&totpKeyPath, "totp-key-file", "", "Path to 32-byte root-only key that encrypts TOTP secrets; needs --public-origin")
	fs.StringVar(&publicOrigin, "public-origin", "", "Origin of the management API, https://host[:port]; when empty, remote management is off")
	fs.StringVar(&metricsListen, "metrics-listen", "", "Loopback address and port for GET /metrics; when empty, no metrics are served")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if strings.TrimSpace(tlsCertPath) == "" || strings.TrimSpace(tlsKeyPath) == "" {
		return fmt.Errorf("%w: tls-cert and tls-key are required (plaintext HTTP fallback is forbidden)", store.ErrInvalidInput)
	}
	if err := serve.ValidateControllerIdentity(controllerID); err != nil {
		return fmt.Errorf("%w: invalid controller identity", store.ErrInvalidInput)
	}
	if strings.TrimSpace(pepperPath) == "" {
		return pepper.ErrInvalidConfig
	}
	// ADR-049/084, AB-10: direct admin callers must reject inconsistent
	// origin settings before preparing storage or applying migrations.
	if err := serve.ValidateArgs(args); err != nil {
		return fmt.Errorf("%w: invalid serve configuration", store.ErrInvalidInput)
	}

	var srcAttr transport.SourceAttributionMode
	switch strings.ToLower(strings.TrimSpace(sourceAttrStr)) {
	case "", "none":
		srcAttr = transport.SourceAttributionNone
	case "direct-tcp":
		srcAttr = transport.SourceAttributionDirectTCP
	default:
		return fmt.Errorf("%w: invalid --source-attribution mode", store.ErrInvalidInput)
	}

	var allowedCIDRs []netip.Prefix
	if strings.TrimSpace(allowedCIDRsCSV) != "" {
		for _, raw := range strings.Split(allowedCIDRsCSV, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("%w: invalid --allowed-tunnel-cidr entry", store.ErrInvalidInput)
			}
			allowedCIDRs = append(allowedCIDRs, p)
		}
	}

	var originCAPool *x509.CertPool
	if originMTLS {
		if strings.TrimSpace(originClientCA) == "" {
			return fmt.Errorf("%w: --origin-client-ca is required with --origin-mtls", store.ErrInvalidInput)
		}
		caPEM, err := serve.ReadTLSFile(originClientCA)
		if err != nil {
			return fmt.Errorf("read origin client CA: %w", store.ErrInvalidInput)
		}
		originCAPool, err = parseOriginClientCAPEM(caPEM)
		if err != nil {
			return err
		}
	}

	var metricsAddr netip.AddrPort
	if metricsListen != "" {
		var err error
		if metricsAddr, err = metrics.ParseListen(metricsListen); err != nil {
			return fmt.Errorf("%w: --metrics-listen needs a loopback address and a port", store.ErrInvalidInput)
		}
	}

	if err := opts.HostGuard.PrepareDaemonDB(dbPath); err != nil {
		return err
	}
	pep, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath))
	if err != nil {
		return err
	}
	var accounts *serve.AccountsConfig
	if totpKeyPath != "" {
		// The key has the same file rules as the pepper (ADR-195).
		totpKey, err := opts.HostGuard.LoadPepper(totpKeyPath, filepath.Dir(dbPath))
		if err != nil {
			return fmt.Errorf("%w: totp key file missing, wrong size, or unsafe permissions", store.ErrInvalidInput)
		}
		accounts = &serve.AccountsConfig{TOTPKey: totpKey, PublicOrigin: publicOrigin}
	}
	var relayKeys relayissue.KeyLoader
	if relayKeyDir != "" {
		relayKeys, err = opts.OpenRelayKeyDir(relayKeyDir, filepath.Dir(dbPath))
		if err != nil {
			return err
		}
	}
	certPEM, err := serve.ReadTLSFile(tlsCertPath)
	if err != nil {
		return fmt.Errorf("read TLS certificate: %w", store.ErrInvalidInput)
	}
	keyPEM, err := serve.ReadTLSFile(tlsKeyPath)
	if err != nil {
		return fmt.Errorf("read TLS key: %w", store.ErrInvalidInput)
	}
	cert, err := parseTLSKeyPairPEM(certPEM, keyPEM)
	if err != nil {
		return err
	}

	defer setRestrictiveUmask()()
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	if err := opts.HostGuard.EnsureDaemonSidecars(dbPath); err != nil {
		return err
	}

	runtimeOwnsEvents = true
	return serve.Run(ctx, serve.Config{
		ControllerID:           controllerID,
		Repo:                   s,
		Pepper:                 pep,
		ListenAddr:             listenAddr,
		Certificates:           []tls.Certificate{cert},
		OriginMTLS:             originMTLS,
		OriginClientCAs:        originCAPool,
		AllowedTunnelCIDRs:     allowedCIDRs,
		MandatoryTunnelPath:    mandatoryTunnel,
		CloudflareOverwritesIP: cloudflareOverwritesIP,
		SourceAttribution:      srcAttr,
		RelayKeys:              relayKeys,
		Accounts:               accounts,
		MetricsListen:          metricsAddr,
		DataDir:                filepath.Dir(dbPath),
		Now:                    opts.Now,
		Stdout:                 stdout,
		Stderr:                 stderr,
		Events:                 events,
	})
}

// parseOriginClientCAPEM parses the bounded --origin-client-ca bytes without
// echoing PEM data or parser internals on failure (AB-21).
func parseOriginClientCAPEM(caPEM []byte) (*x509.CertPool, error) {
	invalid := fmt.Errorf("%w: invalid --origin-client-ca PEM", store.ErrInvalidInput)
	pool := x509.NewCertPool()
	// AppendCertsFromPEM skips blocks it cannot parse, which would silently drop
	// a CA that the operator configured.
	parsed, rest := 0, caPEM
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if block.Type != "CERTIFICATE" || err != nil {
			return nil, invalid
		}
		pool.AddCert(cert)
		parsed++
	}
	// pem.Decode also skips a block with a damaged frame.
	if parsed == 0 || bytes.Count(caPEM, []byte("-----BEGIN")) != parsed {
		return nil, invalid
	}
	return pool, nil
}

// parseTLSKeyPairPEM validates and pairs the bounded server certificate and key
// bytes, zeroing keyPEM before returning regardless of outcome (AB-21).
func parseTLSKeyPairPEM(certPEM, keyPEM []byte) (tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load TLS keypair: %w", store.ErrInvalidInput)
	}
	return cert, nil
}

func openExistingAdminStore(ctx context.Context, dbPath string, guard HostGuard) (*sqlite.Store, error) {
	if err := guard.VerifyExistingDB(dbPath); err != nil {
		return nil, err
	}
	return sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
}

// Shared with the management API.
const maxULACollectionNetworks = ipam.MaxNetworks

var errULACollectionLimit = ipam.ErrNetworkLimit

func collectAllULAPrefixes(ctx context.Context, repo store.Repository) ([]string, error) {
	return ipam.UsedULAPrefixes(ctx, repo)
}

func resolveNetwork(ctx context.Context, repo store.Repository, target string) (*store.Network, error) {
	if target == "" {
		return nil, fmt.Errorf("%w: network identifier is required", store.ErrInvalidInput)
	}
	if id, err := store.ParseID(target); err == nil {
		return repo.GetNetwork(ctx, id)
	}
	if looksLikeNonCanonicalUUID(target) {
		return nil, fmt.Errorf("%w: identifier must be canonical lowercase UUID", store.ErrInvalidInput)
	}
	if err := validateNetworkName(target); err != nil {
		return nil, err
	}
	return repo.GetNetworkByName(ctx, target)
}

func validateNetworkName(name string) error { return store.ValidateName(name) }

func looksLikeNonCanonicalUUID(s string) bool { return store.LooksLikeUUID(s) }

func extractLeadingTarget(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "-help" || s == "--help" || s == "help"
}

func marshalAuditMeta(fields map[string]any) string {
	b, err := json.Marshal(fields)
	if err != nil {
		return "{}"
	}
	return string(b)
}
