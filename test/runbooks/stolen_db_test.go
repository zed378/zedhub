package runbooks_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/loginlimit"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/auth/totp"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func testAdminOpts(now func() time.Time, stdin *strings.Reader) admin.Options {
	opts := admin.Options{
		HostGuard: admin.NewHostGuardForTesting(func() int { return 0 }),
		Now:       now,
	}
	if stdin != nil {
		opts.Stdin = stdin
	}
	return opts
}

func runAdminOK(t *testing.T, opts admin.Options, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := admin.RunWithOptions(context.Background(), args, &stdout, &stderr, "test", opts)
	if code != admin.ExitOK {
		t.Fatalf("admin %v exit=%d stderr=%q stdout=%q", args, code, stderr.String(), stdout.String())
	}
	return stdout.String()
}

func fieldValue(output, key string) string {
	prefix := key + "="
	for _, f := range strings.Fields(output) {
		if strings.HasPrefix(f, prefix) {
			return strings.TrimPrefix(f, prefix)
		}
	}
	return ""
}

// TestAB22_StolenDatabaseRunbookExercise copies a live controller database with
// a user, browser session, API token, TOTP factor, and pre-auth key, checks that
// none of the raw secrets exist in plain form in the stolen copy, executes the
// runbook remediation commands on the original, and verifies that nothing from
// before the theft opens the original.
//
// Production change caught: storing plaintext credentials/keys in SQLite, or
// failing to revoke sessions, API tokens, pre-auth keys, old passwords, or TOTP
// factors when executing the admin commands cited in docs/DEVOPS/03-RUNBOOKS.md.
func TestAB22_StolenDatabaseRunbookExercise(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dbDir := filepath.Join(base, "controller")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	dbPath := filepath.Join(dbDir, "controller.db")
	pepperPath := filepath.Join(base, "controller.pepper")
	var pepBytes [pepper.Size]byte
	copy(pepBytes[:], "synthetic-pepper-bytes-012345678")
	if err := os.WriteFile(pepperPath, pepBytes[:], 0o600); err != nil {
		t.Fatalf("write pepper: %v", err)
	}
	var totpKeyBytes [pepper.Size]byte
	copy(totpKeyBytes[:], "synthetic-totp-key-bytes-8765432")

	nowTime := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return nowTime }
	opts := testAdminOpts(now, nil)

	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Bootstrap, network, and owner account.
	runAdminOK(t, opts, "admin", "bootstrap", "--db", dbPath)
	runAdminOK(t, opts, "admin", "network", "create", "--db", dbPath, "--name", "corp", "--ipv4-prefix", "100.64.10.0/24")

	const oldPassword = "synthetic-initial-password-42"
	const newPassword = "synthetic-rotated-password-99"
	runAdminOK(t, testAdminOpts(now, strings.NewReader(oldPassword+"\n")),
		"admin", "user", "create-owner", "--db", dbPath, "--username", "alice", "--password-stdin")

	// Pre-auth key created through the real admin command.
	preAuthOut := runAdminOK(t, opts, "admin", "preauth-key", "create",
		"--db", dbPath, "--network", "corp", "--pepper-file", pepperPath)
	rawPreAuthKey := fieldValue(preAuthOut, "key")
	preAuthID := fieldValue(preAuthOut, "credential_id")
	if rawPreAuthKey == "" || preAuthID == "" {
		t.Fatalf("missing pre-auth key fields in %q", preAuthOut)
	}

	// Set up auth.Service for real TOTP enrollment, browser session, and API token.
	sealer, err := totp.NewSealer(pepper.FromBytes(totpKeyBytes))
	if err != nil {
		t.Fatalf("totp.NewSealer: %v", err)
	}
	hasher, err := password.New()
	if err != nil {
		t.Fatalf("password.New: %v", err)
	}
	limits, err := loginlimit.New(now)
	if err != nil {
		t.Fatalf("loginlimit.New: %v", err)
	}
	authSvc, err := auth.New(auth.Config{
		Repo: s, Passwords: hasher, Limits: limits, Sealer: sealer, Now: now,
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}

	loginRes, err := authSvc.Login(ctx, auth.LoginInput{Username: "alice", Password: []byte(oldPassword)})
	if err != nil || loginRes.Step != auth.StepEnroll {
		t.Fatalf("initial login got step=%v err=%v, want StepEnroll", loginRes.Step, err)
	}
	enroll, err := authSvc.StartEnrollmentAtLogin(ctx, loginRes.Challenge)
	if err != nil {
		t.Fatalf("StartEnrollmentAtLogin: %v", err)
	}
	// Derive current TOTP code from the base32 secret returned at enrollment.
	alice, err := s.GetPrincipalByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetPrincipalByUsername: %v", err)
	}
	totpCode := currentTOTPCode(t, enroll.SecretBase32, nowTime)

	enrolled, err := authSvc.ConfirmEnrollmentAtLogin(ctx, loginRes.Challenge, totpCode, netip.Addr{})
	if err != nil {
		t.Fatalf("ConfirmEnrollmentAtLogin: %v", err)
	}
	sessionTok := enrolled.Session
	rawSession := sessionTok.Encode()

	// Create an API token bound to alice's session proof.
	nowTime = nowTime.Add(30 * time.Second)
	proof, err := authSvc.Prove(ctx, alice.User.UserID, []byte(oldPassword), auth.Code{TOTP: currentTOTPCode(t, enroll.SecretBase32, nowTime)})
	if err != nil {
		t.Fatalf("authSvc.Prove: %v", err)
	}
	apiTok, err := auth.NewAPIToken()
	if err != nil {
		t.Fatalf("auth.NewAPIToken: %v", err)
	}
	rawAPIToken := apiTok.EncodeAPI()
	tokID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	if _, err := s.CreateAPIToken(ctx, store.CreateAPITokenParams{
		TokenID:      tokID,
		UserID:       alice.User.UserID,
		TokenHash:    apiTok.APIHash(),
		Name:         "automation",
		Scopes:       []string{string(store.PermNodeRead)},
		ExpiresAt:    nowTime.Unix() + 3600,
		PasswordHash: proof.PasswordHash,
		Factor:       proof.Factor,
		NowUnix:      nowTime.Unix(),
		Audit: store.AuditInput{
			Actor: auth.Actor(alice.User.UserID), Action: store.AuditActionTokenCreate,
			TargetType: "api_token", TargetID: &tokID, Outcome: "success",
			MetadataJSON: "{}", OccurredAt: nowTime.Unix(),
		},
	}); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	// Sanity check: before the runbook steps, the session and API token work.
	if _, _, err := authSvc.Authenticate(ctx, sessionTok); err != nil {
		t.Fatalf("session should work before remediation: %v", err)
	}
	if _, err := authSvc.AuthenticateAPIToken(ctx, apiTok); err != nil {
		t.Fatalf("API token should work before remediation: %v", err)
	}

	// Steal a consistent copy of the database.
	stolenPath := filepath.Join(base, "stolen.db")
	if err := s.SnapshotTo(ctx, stolenPath); err != nil {
		t.Fatalf("SnapshotTo: %v", err)
	}
	stolenBytes, err := os.ReadFile(stolenPath)
	if err != nil {
		t.Fatalf("ReadFile stolen copy: %v", err)
	}

	// Prove the stolen copy holds none of the raw secrets in plain form.
	forbidden := map[string][]byte{
		"session token":   []byte(rawSession),
		"API token":       []byte(rawAPIToken),
		"API token body":  []byte(apiTok.Encode()),
		"pre-auth key":    []byte(rawPreAuthKey),
		"password":        []byte(oldPassword),
		"TOTP secret b32": []byte(enroll.SecretBase32),
		"pepper":          pepBytes[:],
		"totp.key":        totpKeyBytes[:],
		"first recovery":  []byte(enrolled.RecoveryCodes[0]),
	}
	for label, val := range forbidden {
		if len(val) > 0 && bytes.Contains(stolenBytes, val) {
			t.Errorf("AB-22: stolen database copy contains plaintext %s", label)
		}
	}

	// Execute the runbook steps on the original database.
	nowTime = nowTime.Add(30 * time.Second)
	runAdminOK(t, testAdminOpts(now, nil), "admin", "session", "revoke-all", "--yes", "--db", dbPath)
	runAdminOK(t, testAdminOpts(now, nil), "admin", "api-token", "revoke-all", "--yes", "--db", dbPath)
	runAdminOK(t, testAdminOpts(now, nil), "admin", "preauth-key", "revoke", preAuthID, "--network", "corp", "--db", dbPath)
	runAdminOK(t, testAdminOpts(now, strings.NewReader(newPassword+"\n")),
		"admin", "user", "reset-password", "alice", "--db", dbPath, "--password-stdin")
	runAdminOK(t, testAdminOpts(now, nil), "admin", "user", "reset-totp", "alice", "--db", dbPath)

	// Prove nothing from before the theft opens the original.
	if _, _, err := authSvc.Authenticate(ctx, sessionTok); !errors.Is(err, auth.ErrNoSession) {
		t.Errorf("stolen session still accepted: err=%v, want ErrNoSession", err)
	}
	if _, err := authSvc.AuthenticateAPIToken(ctx, apiTok); !errors.Is(err, auth.ErrAPIToken) {
		t.Errorf("stolen API token still accepted: err=%v, want ErrAPIToken", err)
	}
	netRec, err := s.GetNetworkByName(ctx, "corp")
	if err != nil {
		t.Fatalf("GetNetworkByName: %v", err)
	}
	credID, err := store.ParseID(preAuthID)
	if err != nil {
		t.Fatalf("ParseID(preAuthID): %v", err)
	}
	creds, err := s.ListPreAuthCredentials(ctx, netRec.NetworkID, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListPreAuthCredentials: %v", err)
	}
	foundRevoked := false
	for _, c := range creds.Items {
		if c.CredentialID == credID {
			if c.RevokedAt == nil {
				t.Error("pre-auth key is still active after revoke")
			}
			foundRevoked = true
		}
	}
	if !foundRevoked {
		t.Error("pre-auth key missing from list after revoke")
	}
	if _, err := authSvc.Login(ctx, auth.LoginInput{Username: "alice", Password: []byte(oldPassword)}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("old password still accepted: err=%v, want ErrInvalidCredentials", err)
	}

	// Prove the new password works and forces fresh TOTP enrollment.
	fresh, err := authSvc.Login(ctx, auth.LoginInput{Username: "alice", Password: []byte(newPassword)})
	if err != nil || fresh.Step != auth.StepEnroll {
		t.Errorf("new password login got step=%v err=%v, want StepEnroll", fresh.Step, err)
	}
}

func currentTOTPCode(t *testing.T, secretBase32 string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretBase32)
	if err != nil {
		t.Fatalf("decode TOTP secret: %v", err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/totp.PeriodSeconds))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}
