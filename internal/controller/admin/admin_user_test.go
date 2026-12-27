package admin_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/diag"
)

func setupUserAdminDB(t *testing.T, bootstrap bool) (string, admin.Options) {
	t.Helper()
	dbPath := initTestDB(t)
	opts := testOpts(0)
	if bootstrap {
		var stdout, stderr bytes.Buffer
		if code := admin.RunWithOptions(context.Background(), []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
			t.Fatalf("bootstrap exit=%d stderr=%q", code, stderr.String())
		}
	}
	return dbPath, opts
}

func optsWithStdin(base admin.Options, input string) admin.Options {
	out := base
	out.Stdin = strings.NewReader(input)
	return out
}

func testPasswordA() string { return "synth-" + "pass-" + "alpha-01" }
func testPasswordB() string { return "synth-" + "pass-" + "bravo-02" }

func makeTestRecoveryCodes(t *testing.T, tag byte) []store.RecoveryCode {
	t.Helper()
	out := make([]store.RecoveryCode, store.RecoveryCodeCount)
	for i := range out {
		id, err := store.NewID()
		if err != nil {
			t.Fatal(err)
		}
		out[i] = store.RecoveryCode{
			CodeID:   id,
			Salt:     [32]byte{tag, byte(i)},
			Verifier: [32]byte{tag, byte(i), 0x01},
		}
	}
	return out
}

func readStoredHash(t *testing.T, dbPath string, userID store.ID) string {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var h string
	if err := db.QueryRowContext(context.Background(), `SELECT password_hash FROM users WHERE user_id = ?`, userID[:]).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}

func countUserDBRows(t *testing.T, dbPath, query string, args ...any) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func seedSessionAndTOTP(t *testing.T, dbPath string, opts admin.Options, userID store.ID, enableTOTP bool, tag byte) (tokHash [32]byte, totpCipher []byte) {
	t.Helper()
	ctx := context.Background()
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	rec, err := s.GetLoginRecordByID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := opts.Now().UTC().Unix()
	var factor store.SecondFactor
	if enableTOTP {
		nonce := [24]byte{tag}
		totpCipher = bytes.Repeat([]byte{0x42, tag}, 18)
		if err := s.StartTOTP(ctx, store.StartTOTPParams{
			UserID:  userID,
			Sealed:  store.SealedSecret{KeyVersion: 1, Nonce: nonce, Ciphertext: totpCipher},
			NowUnix: nowUnix,
			Audit:   store.AuditInput{Actor: "test", Action: store.AuditActionTOTPEnrollStart, TargetType: "user", Outcome: "success", OccurredAt: nowUnix},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ConfirmTOTP(ctx, store.ConfirmTOTPParams{
			UserID:        userID,
			Nonce:         nonce,
			Step:          100,
			RecoveryCodes: makeTestRecoveryCodes(t, tag),
			NowUnix:       nowUnix,
			Audit:         store.AuditInput{Actor: "test", Action: store.AuditActionTOTPEnroll, TargetType: "user", Outcome: "success", OccurredAt: nowUnix},
		}); err != nil {
			t.Fatal(err)
		}
		factor = store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: 101}
	}
	sessID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	tokHash[0] = tag
	tokHash[31] = 0xee
	if _, err := s.CreateSession(ctx, store.CreateSessionParams{
		UserID:  userID,
		Factor:  factor,
		NowUnix: nowUnix,
		Session: store.NewSession{
			SessionID:    sessID,
			TokenHash:    tokHash,
			PasswordHash: rec.PasswordHash,
			Audit:        store.AuditInput{Actor: "test", Action: store.AuditActionSessionCreate, TargetType: "user", Outcome: "success", OccurredAt: nowUnix},
		},
	}); err != nil {
		t.Fatal(err)
	}
	return tokHash, totpCipher
}

func sessionIsLive(t *testing.T, dbPath string, tokHash [32]byte, nowUnix int64) bool {
	t.Helper()
	ctx := context.Background()
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	_, _, err = s.AuthenticateSession(ctx, tokHash, nowUnix)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func TestAdminUser_RefusedBeforeBootstrapAndFirstOwnerOnlyOnce(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupUserAdminDB(t, false)
	pw := testPasswordA()

	// Refused before admin bootstrap.
	var stdout, stderr bytes.Buffer
	code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "create-owner", "--db", dbPath, "--username", "Admin-One", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pw+"\n"))
	if code != admin.ExitConflict {
		t.Fatalf("create-owner before bootstrap exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}
	if !strings.Contains(strings.ToLower(stderr.String()), "bootstrap") {
		t.Fatalf("expected bootstrap refusal message, got %q", stderr.String())
	}
	if n := countUserDBRows(t, dbPath, `SELECT COUNT(*) FROM users`); n != 0 {
		t.Fatalf("expected 0 users before bootstrap, got %d", n)
	}

	// Bootstrap, then create first owner (lowercasing username).
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("bootstrap exit=%d stderr=%q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "user", "create-owner", "--db", dbPath, "--username", "Admin-One", "--display-name", "First Owner", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pw+"\r\n"))
	if code != admin.ExitOK {
		t.Fatalf("create-owner exit=%d stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	if parseField(out, "user_id") == "" || parseField(out, "username") != "admin-one" ||
		parseField(out, "roles") != "owner" || parseField(out, "totp_enabled") != "false" {
		t.Fatalf("unexpected create-owner output: %q", out)
	}
	if !strings.Contains(out, "TOTP") {
		t.Fatalf("create-owner output must explain first login TOTP setup: %q", out)
	}

	// Repeat create-owner refused with ExitConflict and clear message.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "user", "create-owner", "--db", dbPath, "--username", "admin-two", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pw+"\n"))
	if code != admin.ExitConflict {
		t.Fatalf("second create-owner exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}
	if !strings.Contains(strings.ToLower(stderr.String()), "owner") {
		t.Fatalf("expected owner-exists message, got %q", stderr.String())
	}
	if n := countUserDBRows(t, dbPath, `SELECT COUNT(*) FROM users`); n != 1 {
		t.Fatalf("expected 1 user after refused repeat, got %d", n)
	}
}

func TestAdminUser_CreateListAndPagination(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupUserAdminDB(t, true)
	pw := testPasswordA()

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create", "--db", dbPath, "--name", "net-a", "--ipv4-prefix", "10.90.0.0/24",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network create exit=%d stderr=%q", code, stderr.String())
	}
	netID := parseField(stdout.String(), "id")

	// Owner with --network, non-owner without --network, --network without --role, and bad roles refused.
	for name, extra := range map[string][]string{
		"owner-with-network":   {"--role", "owner", "--network", "net-a"},
		"admin-no-network":     {"--role", "network-admin"},
		"auditor-no-network":   {"--role", "network-auditor"},
		"member-no-network":    {"--role", "member"},
		"network-without-role": {"--network", "net-a"},
		"unknown-role":         {"--role", "superadmin", "--network", "net-a"},
		"empty-role":           {"--role", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var o, e bytes.Buffer
			args := append([]string{"admin", "user", "create", "--db", dbPath, "--username", "baduser", "--password-stdin"}, extra...)
			if code := admin.RunWithOptions(ctx, args, &o, &e, "dev", optsWithStdin(opts, pw+"\n")); code != admin.ExitUsage {
				t.Fatalf("exit=%d want=%d stderr=%q", code, admin.ExitUsage, e.String())
			}
		})
	}

	// Create owner, network-admin, and plain user (no role).
	t1 := opts.Now().Add(time.Second)
	t2 := opts.Now().Add(2 * time.Second)
	cases := []struct {
		ts        time.Time
		args      []string
		wantRole  string
		wantNotes bool
	}{
		{opts.Now(), []string{"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password-stdin"}, "owner", true},
		{t1, []string{"admin", "user", "create", "--db", dbPath, "--username", "netadm1", "--role", "network-admin", "--network", "net-a", "--password-stdin"}, "network-admin@" + netID, true},
		{t2, []string{"admin", "user", "create", "--db", dbPath, "--username", "plain1", "--password-stdin"}, "none", false},
	}
	for _, tc := range cases {
		cur := optsWithStdin(opts, pw+"\n")
		cur.Now = func() time.Time { return tc.ts }
		stdout.Reset()
		stderr.Reset()
		if code := admin.RunWithOptions(ctx, tc.args, &stdout, &stderr, "dev", cur); code != admin.ExitOK {
			t.Fatalf("create %v exit=%d stderr=%q", tc.args, code, stderr.String())
		}
		if parseField(stdout.String(), "roles") != tc.wantRole {
			t.Fatalf("roles=%q want=%q out=%q", parseField(stdout.String(), "roles"), tc.wantRole, stdout.String())
		}
		hasNote := strings.Contains(stdout.String(), "TOTP")
		if hasNote != tc.wantNotes {
			t.Fatalf("TOTP note=%t want=%t out=%q", hasNote, tc.wantNotes, stdout.String())
		}
	}

	// Cursor pagination with limit=1 visits all 3 users and never prints a hash.
	seen := map[string]bool{}
	var cursor string
	pages := 0
	for {
		stdout.Reset()
		stderr.Reset()
		args := []string{"admin", "user", "list", "--db", dbPath, "--limit", "1"}
		if cursor != "" {
			args = append(args, "--cursor", cursor)
		}
		if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
			t.Fatalf("list page %d exit=%d stderr=%q", pages, code, stderr.String())
		}
		pages++
		out := stdout.String()
		if strings.Contains(out, "$argon2id$") {
			t.Fatal("user list leaked password hash")
		}
		cursor = ""
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if strings.HasPrefix(line, "next_cursor=") {
				cursor = strings.TrimPrefix(line, "next_cursor=")
				continue
			}
			id := parseField(line, "user_id")
			if id == "" || seen[id] {
				t.Fatalf("bad or duplicate line: %q", line)
			}
			if parseField(line, "username") == "" || parseField(line, "state") != "active" || parseField(line, "roles") == "" || parseField(line, "totp_enabled") != "false" {
				t.Fatalf("missing required fields in list line: %q", line)
			}
			seen[id] = true
		}
		if cursor == "" {
			break
		}
	}
	if len(seen) != 3 || pages != 3 {
		t.Fatalf("pagination got %d users across %d pages, want 3 across 3", len(seen), pages)
	}
}

func TestAdminUser_LastOwnerProtection(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupUserAdminDB(t, true)
	pw := testPasswordA()

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "create-owner", "--db", dbPath, "--username", "owner-a", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pw+"\n")); code != admin.ExitOK {
		t.Fatalf("create-owner exit=%d stderr=%q", code, stderr.String())
	}

	// Single owner cannot be disabled or deleted.
	for _, cmd := range []string{"disable", "delete"} {
		stdout.Reset()
		stderr.Reset()
		code := admin.RunWithOptions(ctx, []string{
			"admin", "user", cmd, "Owner-A", "--db", dbPath,
		}, &stdout, &stderr, "dev", opts)
		if code != admin.ExitConflict {
			t.Fatalf("%s last owner exit=%d want=%d stderr=%q", cmd, code, admin.ExitConflict, stderr.String())
		}
		if !strings.Contains(strings.ToLower(stderr.String()), "last active owner") {
			t.Fatalf("%s last owner message=%q missing reason", cmd, stderr.String())
		}
	}

	// Add a second owner; now the first can be disabled, leaving the second protected.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "create", "--db", dbPath, "--username", "owner-b", "--role", "owner", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pw+"\n")); code != admin.ExitOK {
		t.Fatalf("create owner-b exit=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "disable", "owner-a", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("disable owner-a exit=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "delete", "owner-b", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitConflict || !strings.Contains(strings.ToLower(stderr.String()), "last active owner") {
		t.Fatalf("delete remaining owner-b exit=%d stderr=%q", code, stderr.String())
	}
}

func TestAdminUser_LifecycleCredentialsAndAuditEvents(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupUserAdminDB(t, true)
	pwA := testPasswordA()
	pwB := testPasswordB()
	nowUnix := opts.Now().UTC().Unix()

	// Create owner (with TOTP) and a second member user.
	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "create-owner", "--db", dbPath, "--username", "owner-x", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pwA+"\n")); code != admin.ExitOK {
		t.Fatalf("create-owner exit=%d stderr=%q", code, stderr.String())
	}
	ownerID, err := store.ParseID(parseField(stdout.String(), "user_id"))
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "create", "--db", dbPath, "--username", "alice", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pwA+"\n")); code != admin.ExitOK {
		t.Fatalf("create alice exit=%d stderr=%q", code, stderr.String())
	}
	aliceID, err := store.ParseID(parseField(stdout.String(), "user_id"))
	if err != nil {
		t.Fatal(err)
	}

	// reset-totp removes TOTP credentials, recovery codes, and revokes sessions.
	ownerTok, _ := seedSessionAndTOTP(t, dbPath, opts, ownerID, true, 1)
	if !sessionIsLive(t, dbPath, ownerTok, nowUnix+1) {
		t.Fatal("expected seeded owner session live")
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "reset-totp", ownerID.String(), "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("reset-totp exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "totp_enabled=false") || !strings.Contains(stdout.String(), "TOTP") {
		t.Fatalf("unexpected reset-totp output: %q", stdout.String())
	}
	if sessionIsLive(t, dbPath, ownerTok, nowUnix+1) {
		t.Fatal("owner session survived reset-totp")
	}
	if n := countUserDBRows(t, dbPath, `SELECT COUNT(*) FROM totp_credentials WHERE user_id = ?`, ownerID[:]); n != 0 {
		t.Fatalf("totp_credentials left after reset-totp: %d", n)
	}
	if n := countUserDBRows(t, dbPath, `SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id = ?`, ownerID[:]); n != 0 {
		t.Fatalf("totp_recovery_codes left after reset-totp: %d", n)
	}

	// reset-password updates hash, clears throttle, and revokes sessions.
	oldHash := readStoredHash(t, dbPath, aliceID)
	aliceTok1, _ := seedSessionAndTOTP(t, dbPath, opts, aliceID, false, 2)
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if _, err := s.RecordLoginFailure(ctx, aliceID, nowUnix); err != nil {
			_ = s.Close()
			t.Fatal(err)
		}
	}
	_ = s.Close()

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "reset-password", "Alice", "--db", dbPath, "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, pwB+"\n")); code != admin.ExitOK {
		t.Fatalf("reset-password exit=%d stderr=%q", code, stderr.String())
	}
	newHash := readStoredHash(t, dbPath, aliceID)
	if newHash == oldHash || newHash == "" {
		t.Fatal("reset-password did not replace password hash")
	}
	hasher, err := password.New()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := hasher.Verify(ctx, []byte(pwB), newHash); err != nil || !ok {
		t.Fatalf("new password did not verify: ok=%t err=%v", ok, err)
	}
	if sessionIsLive(t, dbPath, aliceTok1, nowUnix+1) {
		t.Fatal("alice session survived reset-password")
	}
	if n := countUserDBRows(t, dbPath, `SELECT COUNT(*) FROM login_throttle WHERE user_id = ?`, aliceID[:]); n != 0 {
		t.Fatalf("login_throttle remained after reset-password: %d", n)
	}

	// unlock clears login_throttle.
	s, err = sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordLoginFailure(ctx, aliceID, nowUnix); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	_ = s.Close()
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "unlock", "alice", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("unlock exit=%d stderr=%q", code, stderr.String())
	}
	if n := countUserDBRows(t, dbPath, `SELECT COUNT(*) FROM login_throttle WHERE user_id = ?`, aliceID[:]); n != 0 {
		t.Fatalf("login_throttle remained after unlock: %d", n)
	}

	// revoke-sessions ends live sessions and prints count.
	aliceTok2, _ := seedSessionAndTOTP(t, dbPath, opts, aliceID, false, 3)
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "revoke-sessions", aliceID.String(), "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("revoke-sessions exit=%d stderr=%q", code, stderr.String())
	}
	if parseField(stdout.String(), "revoked_sessions") != "1" || sessionIsLive(t, dbPath, aliceTok2, nowUnix+1) {
		t.Fatalf("unexpected revoke-sessions result: %q", stdout.String())
	}

	// disable -> enable -> delete.
	aliceTok3, _ := seedSessionAndTOTP(t, dbPath, opts, aliceID, false, 4)
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "disable", "alice", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("disable exit=%d stderr=%q", code, stderr.String())
	}
	if parseField(stdout.String(), "state") != "disabled" || sessionIsLive(t, dbPath, aliceTok3, nowUnix+1) {
		t.Fatalf("unexpected disable result: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "enable", "alice", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("enable exit=%d stderr=%q", code, stderr.String())
	}
	if parseField(stdout.String(), "state") != "active" {
		t.Fatalf("unexpected enable result: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "delete", "alice", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("delete exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "deleted user "+aliceID.String()) {
		t.Fatalf("unexpected delete output: %q", stdout.String())
	}
	if readStoredHash(t, dbPath, aliceID) != "" {
		t.Fatal("deleted user retained password hash")
	}
	// Deleted user is no longer resolvable.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "unlock", "alice", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitNotFound {
		t.Fatalf("unlock deleted user exit=%d want=%d stderr=%q", code, admin.ExitNotFound, stderr.String())
	}

	// Verify audit event and host-command actor for every change.
	s, err = sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, ev := range audits.Items {
		if strings.HasPrefix(ev.Actor, "host command: admin user ") {
			seen[ev.Action]++
		}
	}
	for action, want := range map[string]int{
		store.AuditActionUserCreate:        2,
		store.AuditActionRoleGrant:         1,
		store.AuditActionTOTPReset:         1,
		store.AuditActionUserPasswordReset: 1,
		store.AuditActionUserUnlock:        1,
		store.AuditActionSessionRevoke:     1,
		store.AuditActionUserDisable:       1,
		store.AuditActionUserEnable:        1,
		store.AuditActionUserDelete:        1,
	} {
		if seen[action] != want {
			t.Fatalf("audit action %q count=%d want=%d", action, seen[action], want)
		}
	}
}

func TestAdminUser_PasswordPolicyArgRefusalAndInputBounds(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupUserAdminDB(t, true)
	pw := testPasswordA()
	canaryArg := "CANARY_" + "ARG_" + "SECRET_12345"

	// Password supplied as flag or positional argument is refused without echoing.
	for name, args := range map[string][]string{
		"long-password-flag":  {"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password", canaryArg},
		"eq-password-flag":    {"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password=" + canaryArg},
		"short-p-flag":        {"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "-p", canaryArg},
		"extra-positional":    {"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password-stdin", canaryArg},
		"both-sources":        {"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password-file", "x", "--password-stdin"},
		"neither-source":      {"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1"},
		"empty-password-file": {"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password-file", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", optsWithStdin(opts, pw+"\n"))
			if code != admin.ExitUsage {
				t.Fatalf("exit=%d want=%d stderr=%q", code, admin.ExitUsage, stderr.String())
			}
			if strings.Contains(stdout.String(), canaryArg) || strings.Contains(stderr.String(), canaryArg) {
				t.Fatal("password argument leaked to output")
			}
		})
	}

	// Bad password policy refused with ExitUsage.
	for name, input := range map[string]string{
		"empty":          "",
		"too-short":      "short-pw\n",
		"double-newline": pw + "\n\n",
		"control-nul":    pw + "\x00\n",
		"over-128-bytes": strings.Repeat("x", 129) + "\n",
	} {
		t.Run("policy-"+name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := admin.RunWithOptions(ctx, []string{
				"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password-stdin",
			}, &stdout, &stderr, "dev", optsWithStdin(opts, input))
			if code != admin.ExitUsage {
				t.Fatalf("exit=%d want=%d stderr=%q", code, admin.ExitUsage, stderr.String())
			}
			if !strings.Contains(stderr.String(), password.ErrPolicy.Error()) {
				t.Fatalf("expected policy error, got %q", stderr.String())
			}
		})
	}

	// Over 1 KiB stdin refused with ExitUsage without echoing bytes.
	var stdout, stderr bytes.Buffer
	oversized := strings.Repeat("Q", 1025)
	code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password-stdin",
	}, &stdout, &stderr, "dev", optsWithStdin(opts, oversized))
	if code != admin.ExitUsage || !strings.Contains(stderr.String(), "1024 byte limit") {
		t.Fatalf("oversized stdin exit=%d stderr=%q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "QQQQ") || strings.Contains(stdout.String(), "QQQQ") {
		t.Fatal("oversized stdin echoed to output")
	}

	// Custom ReadPasswordFile works for --password-file; default rejects missing/non-Linux without path leak.
	fileOpts := opts
	fileOpts.ReadPasswordFile = func(string) ([]byte, error) {
		return []byte(pw), nil
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "create-owner", "--db", dbPath, "--username", "owner1", "--password-file", "synthetic.pw",
	}, &stdout, &stderr, "dev", fileOpts); code != admin.ExitOK {
		t.Fatalf("create-owner with ReadPasswordFile exit=%d stderr=%q", code, stderr.String())
	}

	canaryPath := filepath.Join(filepath.Dir(dbPath), "CANARY_PW_FILE_PATH")
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "user", "reset-password", "owner1", "--db", dbPath, "--password-file", canaryPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitDenied {
		t.Fatalf("default --password-file exit=%d want=%d stderr=%q", code, admin.ExitDenied, stderr.String())
	}
	if strings.Contains(stderr.String(), "CANARY_PW_FILE_PATH") || strings.Contains(stdout.String(), "CANARY_PW_FILE_PATH") {
		t.Fatal("password file path leaked to output")
	}

	// Non-root denied on every user subcommand.
	nonRoot := testOpts(1000)
	for _, sub := range [][]string{
		{"admin", "user", "create-owner", "--db", dbPath, "--username", "u1", "--password-stdin"},
		{"admin", "user", "create", "--db", dbPath, "--username", "u1", "--password-stdin"},
		{"admin", "user", "list", "--db", dbPath},
		{"admin", "user", "reset-password", "owner1", "--db", dbPath, "--password-stdin"},
		{"admin", "user", "reset-totp", "owner1", "--db", dbPath},
		{"admin", "user", "unlock", "owner1", "--db", dbPath},
		{"admin", "user", "disable", "owner1", "--db", dbPath},
		{"admin", "user", "enable", "owner1", "--db", dbPath},
		{"admin", "user", "delete", "owner1", "--db", dbPath},
		{"admin", "user", "revoke-sessions", "owner1", "--db", dbPath},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := admin.RunWithOptions(ctx, sub, &stdout, &stderr, "dev", nonRoot); code != admin.ExitDenied {
			t.Fatalf("non-root %v exit=%d want=%d", sub, code, admin.ExitDenied)
		}
	}

	// Help text lists admin user.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "user", "--help"}, &stdout, &stderr, "dev", opts); code != admin.ExitOK || !strings.Contains(stdout.String(), "create-owner") {
		t.Fatalf("user help exit=%d out=%q", code, stdout.String())
	}
}

func TestAB21_AdminUser_NoSecretsInOutputOrAudit(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupUserAdminDB(t, true)
	pw1 := "SYNTH_" + "PW_ONE_" + "987654321"
	pw2 := "SYNTH_" + "PW_TWO_" + "123456789"
	canaryArg := "SYNTH_" + "FLAG_" + "0011223344"

	var allOut, allErr bytes.Buffer
	run := func(stdin string, args ...string) int {
		var o, e bytes.Buffer
		code := admin.RunWithOptions(ctx, args, &o, &e, "dev", optsWithStdin(opts, stdin))
		allOut.Write(o.Bytes())
		allErr.Write(e.Bytes())
		return code
	}

	if code := run(pw1+"\n", "admin", "user", "create-owner", "--db", dbPath, "--username", "sec-owner", "--password-stdin"); code != admin.ExitOK {
		t.Fatalf("create-owner exit=%d", code)
	}
	ownerID, err := store.ParseID(parseField(allOut.String(), "user_id"))
	if err != nil {
		t.Fatal(err)
	}
	hash1 := readStoredHash(t, dbPath, ownerID)
	_, totpCipher := seedSessionAndTOTP(t, dbPath, opts, ownerID, true, 9)

	if code := run(pw2+"\n", "admin", "user", "reset-password", "sec-owner", "--db", dbPath, "--password-stdin"); code != admin.ExitOK {
		t.Fatalf("reset-password exit=%d", code)
	}
	hash2 := readStoredHash(t, dbPath, ownerID)

	if code := run("", "admin", "user", "list", "--db", dbPath); code != admin.ExitOK {
		t.Fatalf("list exit=%d", code)
	}
	if code := run("", "admin", "user", "reset-totp", "sec-owner", "--db", dbPath); code != admin.ExitOK {
		t.Fatalf("reset-totp exit=%d", code)
	}
	if code := run("", "admin", "user", "unlock", "sec-owner", "--db", dbPath); code != admin.ExitOK {
		t.Fatalf("unlock exit=%d", code)
	}
	if code := run("", "admin", "user", "revoke-sessions", "sec-owner", "--db", dbPath); code != admin.ExitOK {
		t.Fatalf("revoke-sessions exit=%d", code)
	}
	if code := run("", "admin", "user", "create-owner", "--db", dbPath, "--username", "sec-owner2", "--password", canaryArg); code != admin.ExitUsage {
		t.Fatalf("flag password exit=%d", code)
	}

	forbidden := [][]byte{
		[]byte(pw1), []byte(pw2), []byte(canaryArg),
		[]byte(hash1), []byte(hash2), []byte("$argon2id$"),
		totpCipher,
	}
	for label, data := range map[string][]byte{
		"stdout": allOut.Bytes(),
		"stderr": allErr.Bytes(),
	} {
		for _, f := range forbidden {
			if len(f) > 0 && bytes.Contains(data, f) {
				t.Fatalf("%s leaked forbidden secret material", label)
			}
		}
		scanCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := diag.ScanForSecretPatterns(scanCtx, bytes.NewReader(data))
		cancel()
		if err != nil {
			t.Fatalf("%s failed secret pattern scan: %v", label, err)
		}
	}

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range audits.Items {
		row := strings.Join([]string{ev.Actor, ev.Action, ev.TargetType, ev.Outcome, ev.MetadataJSON}, "\n")
		for _, f := range forbidden {
			if len(f) > 0 && bytes.Contains([]byte(row), f) {
				t.Fatalf("audit row %s leaked forbidden secret material", ev.Action)
			}
		}
		scanCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := diag.ScanForSecretPatterns(scanCtx, strings.NewReader(row))
		cancel()
		if err != nil {
			t.Fatalf("audit row %s failed secret pattern scan: %v", ev.Action, err)
		}
	}
}
