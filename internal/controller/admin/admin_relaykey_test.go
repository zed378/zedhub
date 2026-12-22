package admin_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type fakeRelayKeyDir struct {
	mu            sync.Mutex
	seeds         map[[relaykey.KeyIDSize]byte][relaykey.SeedSize]byte
	nextSeeds     [][relaykey.SeedSize]byte
	failOpen      error
	failGenerate  error
	failRemove    map[[relaykey.KeyIDSize]byte]error
	removed       [][relaykey.KeyIDSize]byte
	onAfterGen    func([relaykey.KeyIDSize]byte)
	openCalls     int
	generateCalls int
	lastKeyDir    string
	lastDBDir     string
}

func newFakeRelayKeyDir() *fakeRelayKeyDir {
	return &fakeRelayKeyDir{
		seeds:      make(map[[relaykey.KeyIDSize]byte][relaykey.SeedSize]byte),
		failRemove: make(map[[relaykey.KeyIDSize]byte]error),
	}
}

func (f *fakeRelayKeyDir) opener() func(keyDir, dbDir string) (admin.RelayKeyDir, error) {
	return func(keyDir, dbDir string) (admin.RelayKeyDir, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.openCalls++
		f.lastKeyDir = keyDir
		f.lastDBDir = dbDir
		if f.failOpen != nil {
			return nil, f.failOpen
		}
		if strings.TrimSpace(keyDir) == "" || strings.TrimSpace(dbDir) == "" {
			return nil, relaykey.ErrInvalidConfig
		}
		absKey, err := filepath.Abs(keyDir)
		if err != nil {
			return nil, relaykey.ErrInvalidConfig
		}
		absDB, err := filepath.Abs(dbDir)
		if err != nil {
			return nil, relaykey.ErrInvalidConfig
		}
		rel, relErr := filepath.Rel(absDB, absKey)
		if relErr != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return nil, relaykey.ErrInvalidConfig
		}
		return f, nil
	}
}

func (f *fakeRelayKeyDir) Generate() (relaykey.Key, [relaykey.KeyIDSize]byte, error) {
	f.mu.Lock()
	f.generateCalls++
	if f.failGenerate != nil {
		err := f.failGenerate
		f.mu.Unlock()
		return relaykey.Key{}, [relaykey.KeyIDSize]byte{}, err
	}
	var seed [relaykey.SeedSize]byte
	if len(f.nextSeeds) > 0 {
		seed = f.nextSeeds[0]
		f.nextSeeds = f.nextSeeds[1:]
	} else if _, err := rand.Read(seed[:]); err != nil {
		f.mu.Unlock()
		return relaykey.Key{}, [relaykey.KeyIDSize]byte{}, err
	}
	key := relaykey.FromSeed(seed)
	id, ok := key.KeyID()
	if !ok {
		key.Zero()
		f.mu.Unlock()
		return relaykey.Key{}, [relaykey.KeyIDSize]byte{}, relaykey.ErrInvalidKey
	}
	if _, exists := f.seeds[id]; exists {
		key.Zero()
		f.mu.Unlock()
		return relaykey.Key{}, [relaykey.KeyIDSize]byte{}, relaykey.ErrKeyExists
	}
	f.seeds[id] = seed
	hook := f.onAfterGen
	f.mu.Unlock()
	if hook != nil {
		hook(id)
	}
	return key, id, nil
}

func (f *fakeRelayKeyDir) Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seed, ok := f.seeds[id]
	if !ok {
		return relaykey.Key{}, relaykey.ErrInvalidFile
	}
	return relaykey.FromSeed(seed), nil
}

func (f *fakeRelayKeyDir) Remove(id [relaykey.KeyIDSize]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failRemove[id]; err != nil {
		return err
	}
	delete(f.seeds, id)
	f.removed = append(f.removed, id)
	return nil
}

func (f *fakeRelayKeyDir) List() ([][relaykey.KeyIDSize]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][relaykey.KeyIDSize]byte, 0, len(f.seeds))
	for id := range f.seeds {
		out = append(out, id)
	}
	return out, 0, nil
}

func (f *fakeRelayKeyDir) has(id [relaykey.KeyIDSize]byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.seeds[id]
	return ok
}

func (f *fakeRelayKeyDir) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seeds)
}

func (f *fakeRelayKeyDir) putOrphan(seed [relaykey.SeedSize]byte) [relaykey.KeyIDSize]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := relaykey.FromSeed(seed)
	id, _ := k.KeyID()
	k.Zero()
	f.seeds[id] = seed
	return id
}

func mustHexKeyID(t *testing.T, s string) [relaykey.KeyIDSize]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != relaykey.KeyIDSize {
		t.Fatalf("invalid hex key_id %q: err=%v", s, err)
	}
	var id [relaykey.KeyIDSize]byte
	copy(id[:], b)
	return id
}

func setupRelayKeyAdmin(t *testing.T) (dbPath, keyDir string, fake *fakeRelayKeyDir, opts admin.Options) {
	t.Helper()
	dbPath, baseOpts := setupRelayAdminDB(t)
	keyDir = filepath.Join(filepath.Dir(filepath.Dir(dbPath)), "relay-keys")
	fake = newFakeRelayKeyDir()
	baseOpts.OpenRelayKeyDir = fake.opener()
	return dbPath, keyDir, fake, baseOpts
}

func readFeedStateAt(t *testing.T, dbPath string, nowUnix int64) *store.RelayFeedState {
	t.Helper()
	s, err := sqlite.OpenExisting(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() { _ = s.Close() }()
	st, err := s.ReadRelayState(context.Background(), nowUnix)
	if err != nil {
		t.Fatalf("ReadRelayState: %v", err)
	}
	return st
}

func assertNoSeedLeak(t *testing.T, label string, data []byte, seed [relaykey.SeedSize]byte) {
	t.Helper()
	text := string(data)
	checks := []struct {
		name string
		val  string
	}{
		{"raw", string(seed[:])},
		{"hex-lower", hex.EncodeToString(seed[:])},
		{"hex-upper", strings.ToUpper(hex.EncodeToString(seed[:]))},
		{"std-b64", base64.StdEncoding.EncodeToString(seed[:])},
		{"raw-std-b64", base64.RawStdEncoding.EncodeToString(seed[:])},
		{"url-b64", base64.URLEncoding.EncodeToString(seed[:])},
		{"raw-url-b64", base64.RawURLEncoding.EncodeToString(seed[:])},
	}
	for _, c := range checks {
		if strings.Contains(text, c.val) {
			t.Fatalf("%s leaked seed in %s form", label, c.name)
		}
	}
}

func optsAt(base admin.Options, ts time.Time) admin.Options {
	out := base
	out.Now = func() time.Time { return ts }
	return out
}

func TestAdminRelayKey_UsageAndAccessControl(t *testing.T) {
	ctx := context.Background()
	dbPath, keyDir, fake, opts := setupRelayKeyAdmin(t)

	// Help text includes relay-key and subcommands.
	for _, args := range [][]string{
		{"--help"},
		{"admin"},
		{"admin", "relay-key"},
		{"admin", "relay-key", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
			t.Fatalf("help %v exit=%d stderr=%q", args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "relay-key") {
			t.Fatalf("help %v missing relay-key: %q", args, stdout.String())
		}
	}

	// Non-root denied before DB or key-dir access.
	var stdout, stderr bytes.Buffer
	nonRoot := testOpts(1000)
	nonRoot.OpenRelayKeyDir = fake.opener()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "status", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", nonRoot); code != admin.ExitDenied {
		t.Fatalf("non-root exit=%d want=%d stderr=%q", code, admin.ExitDenied, stderr.String())
	}
	if fake.openCalls != 0 {
		t.Fatalf("non-root opened key dir %d times", fake.openCalls)
	}

	// Key directory inside DB directory refused without echoing the path (AB-21).
	insidePath := filepath.Join(filepath.Dir(dbPath), "canary-secret-keys")
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "status", "--db", dbPath, "--relay-key-dir", insidePath}, &stdout, &stderr, "dev", opts); code != admin.ExitDenied {
		t.Fatalf("key dir inside db exit=%d want=%d stderr=%q", code, admin.ExitDenied, stderr.String())
	}
	if strings.Contains(stderr.String(), "canary-secret-keys") || strings.Contains(stderr.String(), insidePath) {
		t.Fatalf("stderr leaked path: %q", stderr.String())
	}

	// Default --relay-key-dir sits outside the default DB directory.
	stdout.Reset()
	stderr.Reset()
	_ = admin.RunWithOptions(ctx, []string{"admin", "relay-key", "status", "--db", dbPath}, &stdout, &stderr, "dev", opts)
	if fake.lastKeyDir == "" || fake.lastKeyDir != admin.DefaultRelayKeyDir {
		t.Fatalf("default relay key dir = %q, want %q", fake.lastKeyDir, admin.DefaultRelayKeyDir)
	}

	// Empty status succeeds with no lines.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "status", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("empty status exit=%d stderr=%q", code, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "" {
		t.Fatalf("expected empty status, got %q", stdout.String())
	}

	// Open error never echoes path.
	canaryPath := filepath.Join(filepath.Dir(keyDir), "canary-open-dir-path")
	badOpts := opts
	badFake := newFakeRelayKeyDir()
	badFake.failOpen = relaykey.ErrInvalidDir
	badOpts.OpenRelayKeyDir = badFake.opener()
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", canaryPath}, &stdout, &stderr, "dev", badOpts); code != admin.ExitDenied {
		t.Fatalf("invalid dir exit=%d want=%d stderr=%q", code, admin.ExitDenied, stderr.String())
	}
	if strings.Contains(stderr.String(), canaryPath) || strings.Contains(stderr.String(), "canary-open-dir-path") {
		t.Fatalf("stderr leaked path: %q", stderr.String())
	}
}

func TestAdminRelayKey_LifecycleBoundaryStatusAndFeedState(t *testing.T) {
	ctx := context.Background()
	dbPath, keyDir, fake, opts := setupRelayKeyAdmin(t)
	baseTime := opts.Now().UTC()

	// rotate before generate refused with ExitConflict.
	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "rotate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitConflict {
		t.Fatalf("rotate before generate exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}
	if fake.generateCalls != 0 || fake.count() != 0 {
		t.Fatalf("refused rotate generated key material")
	}

	// generate creates K1 active immediately.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("generate K1 exit=%d stderr=%q", code, stderr.String())
	}
	k1Hex := parseField(stdout.String(), "key_id")
	k1ID := mustHexKeyID(t, k1Hex)
	k1Pub := parseField(stdout.String(), "public_key")
	if parseField(stdout.String(), "state") != "active" || len(k1Hex) != 16 || len(k1Pub) != base64.RawURLEncoding.EncodedLen(32) || strings.Contains(k1Pub, "=") {
		t.Fatalf("unexpected generate output: %q", stdout.String())
	}
	if !fake.has(k1ID) {
		t.Fatal("K1 seed file missing after generate")
	}
	st := readFeedStateAt(t, dbPath, baseTime.Unix())
	if st.Revision != 1 || len(st.SigningKeys) != 1 || st.SigningKeys[0].KeyID != k1ID {
		t.Fatalf("unexpected feed after generate: %+v", st)
	}

	// Second generate refused with ExitConflict and leaves no extra file.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitConflict {
		t.Fatalf("second generate exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}
	if fake.count() != 1 {
		t.Fatalf("expected 1 seed file after refused generate, got %d", fake.count())
	}

	// rotate at T0+10 creates pending K2 (activate_at = T0+130) and K1 verify_until = T0+730.
	tRot := baseTime.Add(10 * time.Second)
	tAct2 := tRot.Add(time.Duration(store.RelayKeyActivateLeadSeconds) * time.Second)
	tExp1 := tAct2.Add(time.Duration(store.RelayKeyVerifyOverlapSeconds) * time.Second)

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "rotate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", optsAt(opts, tRot)); code != admin.ExitOK {
		t.Fatalf("rotate K2 exit=%d stderr=%q", code, stderr.String())
	}
	k2Hex := parseField(stdout.String(), "key_id")
	k2ID := mustHexKeyID(t, k2Hex)
	if parseField(stdout.String(), "previous_key_id") != k1Hex || parseField(stdout.String(), "state") != "pending" {
		t.Fatalf("unexpected rotate output: %q", stdout.String())
	}
	if !fake.has(k1ID) || !fake.has(k2ID) {
		t.Fatal("both K1 and K2 files must exist during pending/overlap")
	}

	// While K2 is pending, rotate and generate both refuse with ExitConflict.
	for _, sub := range []string{"rotate", "generate"} {
		stdout.Reset()
		stderr.Reset()
		if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", sub, "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", optsAt(opts, tRot.Add(time.Second))); code != admin.ExitConflict {
			t.Fatalf("%s with pending key exit=%d want=%d stderr=%q", sub, code, admin.ExitConflict, stderr.String())
		}
	}

	// Exact boundary status checks:
	// - T_act2 - 1: K1=active, K2=pending
	// - T_act2:     K1=verify-only, K2=active
	// - T_exp1 - 1: K1=verify-only, K2=active
	// - T_exp1:     K1=expired, K2=active
	statusStates := func(ts time.Time) map[string]string {
		t.Helper()
		var out, errBuf bytes.Buffer
		if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "status", "--db", dbPath, "--relay-key-dir", keyDir}, &out, &errBuf, "dev", optsAt(opts, ts)); code != admin.ExitOK {
			t.Fatalf("status at %v exit=%d stderr=%q", ts, code, errBuf.String())
		}
		res := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if line == "" {
				continue
			}
			id := parseField(line, "key_id")
			state := parseField(line, "state")
			pub := parseField(line, "public_key")
			if len(id) != 16 || len(pub) != base64.RawURLEncoding.EncodedLen(32) || strings.Contains(pub, "=") {
				t.Fatalf("malformed status line: %q", line)
			}
			res[id] = state
		}
		return res
	}

	boundaryChecks := []struct {
		name string
		ts   time.Time
		k1   string
		k2   string
		feed int
	}{
		{"activate_minus_1", tAct2.Add(-time.Second), "active", "pending", 2},
		{"activate_exact", tAct2, "verify-only", "active", 2},
		{"verify_until_minus_1", tExp1.Add(-time.Second), "verify-only", "active", 2},
		{"verify_until_exact", tExp1, "expired", "active", 1},
	}
	for _, bc := range boundaryChecks {
		got := statusStates(bc.ts)
		if got[k1Hex] != bc.k1 || got[k2Hex] != bc.k2 {
			t.Fatalf("boundary %s: got=%v want k1=%s k2=%s", bc.name, got, bc.k1, bc.k2)
		}
		st = readFeedStateAt(t, dbPath, bc.ts.Unix())
		if len(st.SigningKeys) != bc.feed {
			t.Fatalf("boundary %s: feed keys=%d want=%d", bc.name, len(st.SigningKeys), bc.feed)
		}
	}

	// Put a younger orphan file (no DB row); next rotate must remove expired K1 (via Selection.Deletable)
	// and keep K2, K3, and the orphan.
	var orphanSeed [relaykey.SeedSize]byte
	for i := range orphanSeed {
		orphanSeed[i] = 0x5a + byte(i)
	}
	orphanID := fake.putOrphan(orphanSeed)

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "rotate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", optsAt(opts, tExp1)); code != admin.ExitOK {
		t.Fatalf("rotate K3 exit=%d stderr=%q", code, stderr.String())
	}
	k3Hex := parseField(stdout.String(), "key_id")
	k3ID := mustHexKeyID(t, k3Hex)
	if fake.has(k1ID) {
		t.Fatal("expired K1 seed file was not removed after rotate")
	}
	if !fake.has(k2ID) || !fake.has(k3ID) || !fake.has(orphanID) {
		t.Fatal("active K2, pending K3, or orphan file was unexpectedly removed")
	}

	// Retire sole active key K2 (while K3 is pending) without --force-no-signing is refused.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", k2Hex}, &stdout, &stderr, "dev", optsAt(opts, tExp1.Add(time.Second))); code != admin.ExitConflict {
		t.Fatalf("retire sole active without force exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}

	// Retire K2 with --force-no-signing succeeds and removes K2's seed file; status shows retired.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", k2Hex, "--force-no-signing"}, &stdout, &stderr, "dev", optsAt(opts, tExp1.Add(time.Second))); code != admin.ExitOK {
		t.Fatalf("retire K2 force exit=%d stderr=%q", code, stderr.String())
	}
	if fake.has(k2ID) || !fake.has(k3ID) {
		t.Fatal("expected K2 file removed and pending K3 file kept")
	}
	st = readFeedStateAt(t, dbPath, tExp1.Add(time.Second).Unix())
	if len(st.SigningKeys) != 1 || st.SigningKeys[0].KeyID != k3ID {
		t.Fatalf("feed after retiring K2 = %+v, want only K3", st.SigningKeys)
	}
	if got := statusStates(tExp1.Add(time.Second)); got[k2Hex] != "retired" || got[k3Hex] != "pending" {
		t.Fatalf("unexpected status after force retire: %v", got)
	}

	// Already retired K2 can still be marked --compromised without replacing pending/future keys.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", k2Hex, "--compromised"}, &stdout, &stderr, "dev", optsAt(opts, tExp1.Add(2*time.Second))); code != admin.ExitOK {
		t.Fatalf("mark retired K2 compromised exit=%d stderr=%q", code, stderr.String())
	}
	if got := statusStates(tExp1.Add(2 * time.Second)); got[k2Hex] != "compromised" {
		t.Fatalf("expected K2 compromised, got %v", got)
	}
	st = readFeedStateAt(t, dbPath, tExp1.Add(2*time.Second).Unix())
	if len(st.CompromisedKeyIDs) != 1 || st.CompromisedKeyIDs[0] != k2ID {
		t.Fatalf("compromised list = %x, want [%x]", st.CompromisedKeyIDs, k2ID)
	}

	// Once K3 activates, retiring active K3 with --compromised creates K4 immediately with zero overlap.
	tAct3 := tExp1.Add(time.Duration(store.RelayKeyActivateLeadSeconds) * time.Second)
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", k3Hex, "--compromised"}, &stdout, &stderr, "dev", optsAt(opts, tAct3)); code != admin.ExitOK {
		t.Fatalf("compromise active K3 exit=%d stderr=%q", code, stderr.String())
	}
	k4Hex := parseField(stdout.String(), "replacement_key_id")
	k4ID := mustHexKeyID(t, k4Hex)
	if !fake.has(k4ID) || fake.has(k3ID) {
		t.Fatal("expected replacement K4 file kept and compromised K3 file removed")
	}
	if got := statusStates(tAct3); got[k3Hex] != "compromised" || got[k4Hex] != "active" {
		t.Fatalf("unexpected status after compromising K3: %v", got)
	}
	st = readFeedStateAt(t, dbPath, tAct3.Unix())
	if len(st.SigningKeys) != 1 || st.SigningKeys[0].KeyID != k4ID {
		t.Fatalf("feed keys after K3 compromise = %+v, want only K4", st.SigningKeys)
	}
	if len(st.CompromisedKeyIDs) != 2 || st.CompromisedKeyIDs[0] != k3ID || st.CompromisedKeyIDs[1] != k2ID {
		t.Fatalf("feed compromised = %x, want [K3, K2]", st.CompromisedKeyIDs)
	}
}

func TestAdminRelayKey_ForcedAuditFailureRemovesNewFileAndLeavesNoRow(t *testing.T) {
	ctx := context.Background()
	dbPath, keyDir, fake, opts := setupRelayKeyAdmin(t)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_rk_gen_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'relay_key.generate' BEGIN SELECT RAISE(ABORT, 'injected rk gen audit fault'); END`); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("generate succeeded despite audit failure")
	}
	if !strings.Contains(stderr.String(), "relay signing key metadata commit failed") {
		t.Fatalf("expected fixed commit error message, got %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "injected rk gen audit fault") {
		t.Fatalf("stderr leaked raw trigger message: %q", stderr.String())
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_signing_keys`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 || fake.count() != 0 {
		t.Fatalf("generate rollback leaked row=%d files=%d", count, fake.count())
	}

	// Now succeed on generate, then force audit failure on rotate and compromise retire.
	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_rk_gen_audit`); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("generate exit=%d stderr=%q", code, stderr.String())
	}
	k1Hex := parseField(stdout.String(), "key_id")

	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_rk_rot_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'relay_key.rotate' BEGIN SELECT RAISE(ABORT, 'injected rk rot audit fault'); END`); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "rotate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("rotate succeeded despite audit failure")
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_signing_keys`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 || fake.count() != 1 {
		t.Fatalf("rotate rollback leaked row=%d files=%d", count, fake.count())
	}

	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_rk_ret_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'relay_key.retire' BEGIN SELECT RAISE(ABORT, 'injected rk ret audit fault'); END`); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", k1Hex, "--compromised"}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("compromise retire succeeded despite audit failure")
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_signing_keys`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 || fake.count() != 1 {
		t.Fatalf("compromise retire rollback leaked row=%d files=%d", count, fake.count())
	}
	st := readFeedStateAt(t, dbPath, opts.Now().UTC().Unix())
	if len(st.CompromisedKeyIDs) != 0 || len(st.SigningKeys) != 1 {
		t.Fatalf("feed state mutated after compromise audit failure: %+v", st)
	}
}

func TestAdminRelayKey_RacingRotatesOnlyOneWins(t *testing.T) {
	ctx := context.Background()
	dbPath, keyDir, fake, opts := setupRelayKeyAdmin(t)

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("generate exit=%d stderr=%q", code, stderr.String())
	}
	k1ID := mustHexKeyID(t, parseField(stdout.String(), "key_id"))

	// Barrier after Generate ensures both racing commands pre-checked and saw no pending key,
	// and both wrote their candidate seed file before entering the DB transaction.
	var arrived atomic.Int32
	bothGenerated := make(chan struct{})
	fake.mu.Lock()
	fake.onAfterGen = func(_ [relaykey.KeyIDSize]byte) {
		if arrived.Add(1) == 2 {
			close(bothGenerated)
		}
		<-bothGenerated
	}
	fake.mu.Unlock()

	codes := make([]int, 2)
	outs := make([]string, 2)
	errs := make([]string, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			codes[i] = admin.RunWithOptions(ctx, []string{"admin", "relay-key", "rotate", "--db", dbPath, "--relay-key-dir", keyDir}, &o, &e, "dev", opts)
			outs[i] = o.String()
			errs[i] = e.String()
		}()
	}
	wg.Wait()

	wins, conflicts := 0, 0
	var winnerID [relaykey.KeyIDSize]byte
	for i := 0; i < 2; i++ {
		switch codes[i] {
		case admin.ExitOK:
			wins++
			winnerID = mustHexKeyID(t, parseField(outs[i], "key_id"))
		case admin.ExitConflict:
			conflicts++
		default:
			t.Fatalf("goroutine %d unexpected exit=%d stderr=%q", i, codes[i], errs[i])
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("race result wins=%d conflicts=%d, want 1 and 1 (codes=%v errs=%v)", wins, conflicts, codes, errs)
	}
	if !fake.has(k1ID) || !fake.has(winnerID) || fake.count() != 2 {
		t.Fatalf("expected exactly K1 and winner seed files, got count=%d", fake.count())
	}
}

func TestAdminRelayKey_FailedRemovalWarnsWithoutUndo(t *testing.T) {
	ctx := context.Background()
	dbPath, keyDir, fake, opts := setupRelayKeyAdmin(t)
	baseTime := opts.Now().UTC()

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("generate exit=%d stderr=%q", code, stderr.String())
	}
	k1Hex := parseField(stdout.String(), "key_id")
	k1ID := mustHexKeyID(t, k1Hex)

	// Force removal failure on K1; retire must still succeed and warn on stderr.
	fake.mu.Lock()
	fake.failRemove[k1ID] = errors.New("synthetic-path-secret-do-not-print")
	fake.mu.Unlock()

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", k1Hex, "--force-no-signing"}, &stdout, &stderr, "dev", optsAt(opts, baseTime.Add(time.Second))); code != admin.ExitOK {
		t.Fatalf("retire with failed removal exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning:") {
		t.Fatalf("expected fixed warning on stderr, got %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "synthetic-path-secret-do-not-print") || strings.Contains(stderr.String(), keyDir) {
		t.Fatalf("warning leaked path or raw error: %q", stderr.String())
	}
	st := readFeedStateAt(t, dbPath, baseTime.Add(time.Second).Unix())
	if len(st.SigningKeys) != 0 {
		t.Fatalf("retire was undone despite successful DB commit: %+v", st.SigningKeys)
	}
}

func TestAdminRelayKey_SeedCanaryNeverAppearsInOutputOrAudit(t *testing.T) {
	ctx := context.Background()
	dbPath, keyDir, fake, opts := setupRelayKeyAdmin(t)
	baseTime := opts.Now().UTC()

	// Split literals avoid secret-scanner hits while creating distinctive 32-byte canaries (AB-21).
	seedStr1 := "CAN" + "ARY_RK_" + "SEED_ONE__" + "0123456789ab"
	seedStr2 := "CAN" + "ARY_RK_" + "SEED_TWO__" + "fedcba987654"
	seedStr3 := "CAN" + "ARY_RK_" + "SEED_THREE" + "_a1b2c3d4e5f"
	var s1, s2, s3 [relaykey.SeedSize]byte
	copy(s1[:], seedStr1)
	copy(s2[:], seedStr2)
	copy(s3[:], seedStr3)
	fake.nextSeeds = [][relaykey.SeedSize]byte{s1, s2, s3}

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("generate exit=%d stderr=%q", code, stderr.String())
	}
	k1Hex := parseField(stdout.String(), "key_id")
	assertNoSeedLeak(t, "generate stdout", stdout.Bytes(), s1)
	assertNoSeedLeak(t, "generate stderr", stderr.Bytes(), s1)

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "rotate", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", optsAt(opts, baseTime.Add(5*time.Second))); code != admin.ExitOK {
		t.Fatalf("rotate exit=%d stderr=%q", code, stderr.String())
	}
	assertNoSeedLeak(t, "rotate stdout", stdout.Bytes(), s2)
	assertNoSeedLeak(t, "rotate stderr", stderr.Bytes(), s2)

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "status", "--db", dbPath, "--relay-key-dir", keyDir}, &stdout, &stderr, "dev", optsAt(opts, baseTime.Add(6*time.Second))); code != admin.ExitOK {
		t.Fatalf("status exit=%d stderr=%q", code, stderr.String())
	}
	for _, sd := range [][relaykey.SeedSize]byte{s1, s2} {
		assertNoSeedLeak(t, "status stdout", stdout.Bytes(), sd)
		assertNoSeedLeak(t, "status stderr", stderr.Bytes(), sd)
	}

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", k1Hex, "--compromised"}, &stdout, &stderr, "dev", optsAt(opts, baseTime.Add(7*time.Second))); code != admin.ExitOK {
		t.Fatalf("retire exit=%d stderr=%q", code, stderr.String())
	}
	for _, sd := range [][relaykey.SeedSize]byte{s1, s2, s3} {
		assertNoSeedLeak(t, "retire stdout", stdout.Bytes(), sd)
		assertNoSeedLeak(t, "retire stderr", stderr.Bytes(), sd)
	}

	// Audit rows must never carry seed material either.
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
		for _, sd := range [][relaykey.SeedSize]byte{s1, s2, s3} {
			assertNoSeedLeak(t, "audit metadata "+ev.Action, []byte(ev.MetadataJSON), sd)
		}
	}
}

func TestAdminRelayKey_InvalidFlagsAndArguments(t *testing.T) {
	ctx := context.Background()
	dbPath, keyDir, _, opts := setupRelayKeyAdmin(t)
	canaryID := "CAN" + "ARY_BAD_" + "KEYID"

	cases := []struct {
		name string
		args []string
		want int
	}{
		{"unknown-sub", []string{"admin", "relay-key", "nope"}, admin.ExitUsage},
		{"retire-missing-key-id", []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir}, admin.ExitUsage},
		{"retire-uppercase-key-id", []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", "0123456789ABCDEF"}, admin.ExitUsage},
		{"retire-zero-key-id", []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", "0000000000000000"}, admin.ExitUsage},
		{"retire-bad-key-id-canary", []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", canaryID}, admin.ExitUsage},
		{"retire-compromised-with-force", []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", "0123456789abcdef", "--compromised", "--force-no-signing"}, admin.ExitUsage},
		{"retire-unknown-key-id", []string{"admin", "relay-key", "retire", "--db", dbPath, "--relay-key-dir", keyDir, "--key-id", "0123456789abcdef"}, admin.ExitNotFound},
		{"extra-arg-status", []string{"admin", "relay-key", "status", "--db", dbPath, "--relay-key-dir", keyDir, "extra"}, admin.ExitUsage},
		{"extra-arg-generate", []string{"admin", "relay-key", "generate", "--db", dbPath, "--relay-key-dir", keyDir, "extra"}, admin.ExitUsage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := admin.RunWithOptions(ctx, tc.args, &stdout, &stderr, "dev", opts)
			if code != tc.want {
				t.Fatalf("exit=%d want=%d stderr=%q", code, tc.want, stderr.String())
			}
			if strings.Contains(stderr.String(), canaryID) || strings.Contains(stdout.String(), canaryID) {
				t.Fatalf("canary leaked: stdout=%q stderr=%q", stdout.String(), stderr.String())
			}
		})
	}
}
