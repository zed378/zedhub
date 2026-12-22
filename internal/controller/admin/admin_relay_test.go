package admin_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/preauthkey"
)

func syntheticRelayPubKey(t *testing.T, fill byte) string {
	t.Helper()
	var key [32]byte
	for i := range key {
		key[i] = fill + byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(key[:])
}

func randomRelayPubKey(t *testing.T) string {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if key == ([32]byte{}) {
		key[0] = 1
	}
	return base64.RawURLEncoding.EncodeToString(key[:])
}

func parseField(out, key string) string {
	prefix := key + "="
	for _, f := range strings.Fields(out) {
		if strings.HasPrefix(f, prefix) {
			return strings.TrimPrefix(f, prefix)
		}
	}
	return ""
}

func setupRelayAdminDB(t *testing.T) (string, admin.Options) {
	t.Helper()
	dbPath := initTestDB(t)
	opts := testOpts(0)
	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(context.Background(), []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("bootstrap exit=%d stderr=%q", code, stderr.String())
	}
	return dbPath, opts
}

func enrollNodeForRevokeTest(t *testing.T, dbPath string, opts admin.Options, netName, nodeName string, seed byte) (store.ID, store.ID) {
	t.Helper()
	ctx := context.Background()
	pepperPath := filepath.Join(filepath.Dir(filepath.Dir(dbPath)), "secrets", "pepper.key")
	if _, err := os.Stat(pepperPath); os.IsNotExist(err) {
		writeTestPepperFile(t, filepath.Dir(pepperPath))
	}

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create", "--db", dbPath, "--name", netName, "--ipv4-prefix", "10.80.0.0/24",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network create exit=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "create", "--db", dbPath, "--pepper-file", pepperPath, "--network", netName,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("preauth-key create exit=%d stderr=%q", code, stderr.String())
	}
	rawKey := parseField(stdout.String(), "key")
	parsed, err := preauthkey.Parse(rawKey)
	if err != nil {
		t.Fatalf("preauthkey.Parse: %v", err)
	}
	rawPepper, err := os.ReadFile(pepperPath)
	if err != nil {
		t.Fatalf("ReadFile pepper: %v", err)
	}
	var pep [32]byte
	copy(pep[:], rawPepper)

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	netRec, err := s.GetNetworkByName(ctx, netName)
	if err != nil {
		t.Fatal(err)
	}
	var mPub, nPub [32]byte
	mPub[0] = seed
	nPub[0] = seed + 100
	ip4 := [4]byte{10, 80, 0, seed}
	var ip6 [16]byte
	ip6[0], ip6[1], ip6[15] = 0xfd, 0x80, seed
	nowUnix := opts.Now().UTC().Unix()
	res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netRec.NetworkID,
		ClientOpID:     []byte("op-" + nodeName),
		MachinePubKey:  mPub,
		NodePubKey:     nPub,
		NodeName:       nodeName,
		PresentedToken: []byte(parsed.WireValue()),
		Pepper:         pep,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        nowUnix,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     "node.enroll",
			TargetType: "node",
			Outcome:    "success",
			OccurredAt: nowUnix,
		},
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	return netRec.NetworkID, res.Node.Node.NodeID
}

func TestAdminRelay_LifecycleAndValidation(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupRelayAdminDB(t)
	key1 := syntheticRelayPubKey(t, 0x11)
	key2 := syntheticRelayPubKey(t, 0x41)

	// Non-root caller denied before DB access (ADR-075).
	nonRoot := testOpts(1000)
	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "list", "--db", dbPath}, &stdout, &stderr, "dev", nonRoot); code != admin.ExitDenied {
		t.Fatalf("non-root relay list exit=%d want=%d stderr=%q", code, admin.ExitDenied, stderr.String())
	}

	// Add relay with explicit IPv4, IPv6, and default ports (443, 3478).
	stdout.Reset()
	stderr.Reset()
	code := admin.RunWithOptions(ctx, []string{
		"admin", "relay", "add",
		"--db", dbPath,
		"--name", "relay-one",
		"--hostname", "relay-1.zhlab.test",
		"--tls-name", "relay-1.zhlab.test",
		"--identity-key", key1,
		"--ipv4", "198.51.100.10",
		"--ipv6", "2001:db8::10",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("relay add exit=%d stderr=%q", code, stderr.String())
	}
	relayID := parseField(stdout.String(), "relay_id")
	if relayID == "" {
		t.Fatalf("relay add missing relay_id: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "tcp_port=443") || !strings.Contains(stdout.String(), "udp_stun_port=3478") ||
		!strings.Contains(stdout.String(), "udp_relay_port=0") || !strings.Contains(stdout.String(), "identity_key="+key1) {
		t.Fatalf("unexpected relay add output: %q", stdout.String())
	}

	// Duplicate name and duplicate identity key refused with ExitConflict.
	for name, args := range map[string][]string{
		"dup-name": {
			"admin", "relay", "add", "--db", dbPath, "--name", "relay-one",
			"--hostname", "relay-2.zhlab.test", "--tls-name", "relay-2.zhlab.test", "--identity-key", key2,
		},
		"dup-key": {
			"admin", "relay", "add", "--db", dbPath, "--name", "relay-dup-key",
			"--hostname", "relay-2.zhlab.test", "--tls-name", "relay-2.zhlab.test", "--identity-key", key1,
		},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", opts); code != admin.ExitConflict {
			t.Fatalf("%s exit=%d want=%d stderr=%q", name, code, admin.ExitConflict, stderr.String())
		}
	}

	// get by name and inspect by UUID return the same non-secret metadata.
	for _, tc := range []struct {
		sub    string
		target string
	}{
		{"get", "relay-one"},
		{"inspect", relayID},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := admin.RunWithOptions(ctx, []string{"admin", "relay", tc.sub, tc.target, "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
			t.Fatalf("relay %s %s exit=%d stderr=%q", tc.sub, tc.target, code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "relay_id="+relayID) || !strings.Contains(out, "name=relay-one") ||
			!strings.Contains(out, "ipv4=198.51.100.10") || !strings.Contains(out, "ipv6=2001:db8::10") ||
			!strings.Contains(out, "state=enabled") {
			t.Fatalf("unexpected relay %s output: %q", tc.sub, out)
		}
	}

	// Non-canonical uppercase UUID rejected with ExitUsage (ADR-062).
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "get", strings.ToUpper(relayID), "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitUsage {
		t.Fatalf("uppercase UUID exit=%d want=%d stderr=%q", code, admin.ExitUsage, stderr.String())
	}

	// Unknown relay returns ExitNotFound.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "get", "no-such-relay", "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitNotFound {
		t.Fatalf("unknown relay exit=%d want=%d stderr=%q", code, admin.ExitNotFound, stderr.String())
	}

	// Update requires at least one flag.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "update", "relay-one", "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitUsage {
		t.Fatalf("empty update exit=%d want=%d stderr=%q", code, admin.ExitUsage, stderr.String())
	}

	// Update rejects empty --ipv4/--ipv6 and conflicting --ipv4 + --clear-ipv4.
	for name, flags := range map[string][]string{
		"empty-ipv4":    {"--ipv4", ""},
		"empty-ipv6":    {"--ipv6", ""},
		"both-ipv4":     {"--ipv4", "198.51.100.20", "--clear-ipv4"},
		"both-ipv6":     {"--ipv6", "2001:db8::20", "--clear-ipv6"},
		"empty-name":    {"--name", ""},
		"empty-host":    {"--hostname", ""},
		"empty-tls":     {"--tls-name", ""},
		"empty-key":     {"--identity-key", ""},
		"zero-tcp-port": {"--tcp-port", "0"},
	} {
		stdout.Reset()
		stderr.Reset()
		args := append([]string{"admin", "relay", "update", "relay-one", "--db", dbPath}, flags...)
		if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", opts); code != admin.ExitUsage {
			t.Fatalf("update %s exit=%d want=%d stderr=%q", name, code, admin.ExitUsage, stderr.String())
		}
	}

	// Partial update changes only specified flags; other fields remain intact.
	laterOpts := opts
	laterOpts.Now = func() time.Time { return opts.Now().Add(time.Minute) }
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "relay", "update", "relay-one", "--db", dbPath,
		"--tcp-port", "8443", "--udp-stun-port", "0", "--clear-ipv6",
	}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("partial update exit=%d stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "hostname=relay-1.zhlab.test") || !strings.Contains(out, "tcp_port=8443") ||
		!strings.Contains(out, "udp_stun_port=0") || !strings.Contains(out, "ipv4=198.51.100.10") ||
		!strings.Contains(out, "ipv6=none") || !strings.Contains(out, "identity_key="+key1) {
		t.Fatalf("unexpected partial update output: %q", out)
	}

	// Disable -> double disable refused -> enable -> double enable refused.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "disable", "relay-one", "--db", dbPath}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("disable exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=disabled") {
		t.Fatalf("unexpected disable output: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "disable", relayID, "--db", dbPath}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitConflict {
		t.Fatalf("double disable exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "enable", "relay-one", "--db", dbPath}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("enable exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=enabled") {
		t.Fatalf("unexpected enable output: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "enable", relayID, "--db", dbPath}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitConflict {
		t.Fatalf("double enable exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}

	// Remove is terminal: omitted from default list, present with --include-removed, not editable or re-enableable.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "remove", "relay-one", "--db", dbPath}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("remove exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=removed") {
		t.Fatalf("unexpected remove output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "list", "--db", dbPath}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("list exit=%d stderr=%q", code, stderr.String())
	}
	if strings.Contains(stdout.String(), relayID) {
		t.Fatalf("removed relay appeared in default list: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay", "list", "--db", dbPath, "--include-removed"}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("list --include-removed exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), relayID) || !strings.Contains(stdout.String(), "state=removed") {
		t.Fatalf("removed relay missing from --include-removed list: %q", stdout.String())
	}

	for name, args := range map[string][]string{
		"update-removed":  {"admin", "relay", "update", "relay-one", "--db", dbPath, "--tcp-port", "9443"},
		"enable-removed":  {"admin", "relay", "enable", "relay-one", "--db", dbPath},
		"disable-removed": {"admin", "relay", "disable", relayID, "--db", dbPath},
		"remove-removed":  {"admin", "relay", "remove", relayID, "--db", dbPath},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", laterOpts); code != admin.ExitConflict {
			t.Fatalf("%s exit=%d want=%d stderr=%q", name, code, admin.ExitConflict, stderr.String())
		}
	}

	// Verify audit actions were recorded for every mutation.
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	seenActions := map[string]int{}
	for _, ev := range audits.Items {
		if !strings.HasPrefix(ev.Actor, "host command") {
			t.Fatalf("unexpected actor %q", ev.Actor)
		}
		seenActions[ev.Action]++
	}
	for _, want := range []string{
		store.AuditActionRelayAdd,
		store.AuditActionRelayUpdate,
		store.AuditActionRelayDisable,
		store.AuditActionRelayEnable,
		store.AuditActionRelayRemove,
	} {
		if seenActions[want] != 1 {
			t.Fatalf("audit action %q count=%d want=1", want, seenActions[want])
		}
	}
}

func TestAdminRelay_Capacity17thRefusedAndPagination(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupRelayAdminDB(t)
	var stdout, stderr bytes.Buffer

	for i := 0; i < store.MaxEnabledRelays; i++ {
		stdout.Reset()
		stderr.Reset()
		curOpts := opts
		ts := opts.Now().Add(time.Duration(i) * time.Second)
		curOpts.Now = func() time.Time { return ts }
		code := admin.RunWithOptions(ctx, []string{
			"admin", "relay", "add",
			"--db", dbPath,
			"--name", fmt.Sprintf("r-%02d", i),
			"--hostname", fmt.Sprintf("r-%02d.zhlab.test", i),
			"--tls-name", fmt.Sprintf("r-%02d.zhlab.test", i),
			"--identity-key", randomRelayPubKey(t),
		}, &stdout, &stderr, "dev", curOpts)
		if code != admin.ExitOK {
			t.Fatalf("relay %d add exit=%d stderr=%q", i, code, stderr.String())
		}
	}

	// 17th enabled relay refused with ExitConflict.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "relay", "add",
		"--db", dbPath,
		"--name", "r-overflow",
		"--hostname", "overflow.zhlab.test",
		"--tls-name", "overflow.zhlab.test",
		"--identity-key", randomRelayPubKey(t),
	}, &stdout, &stderr, "dev", opts); code != admin.ExitConflict {
		t.Fatalf("17th relay add exit=%d want=%d stderr=%q", code, admin.ExitConflict, stderr.String())
	}

	// Cursor pagination across all 16 relays.
	seen := map[string]bool{}
	var cursor string
	pages := 0
	for {
		stdout.Reset()
		stderr.Reset()
		args := []string{"admin", "relay", "list", "--db", dbPath, "--limit", "6"}
		if cursor != "" {
			args = append(args, "--cursor", cursor)
		}
		if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
			t.Fatalf("relay list page %d exit=%d stderr=%q", pages, code, stderr.String())
		}
		pages++
		cursor = ""
		for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
			if strings.HasPrefix(line, "next_cursor=") {
				cursor = strings.TrimPrefix(line, "next_cursor=")
				continue
			}
			id := parseField(line, "relay_id")
			if id == "" || seen[id] {
				t.Fatalf("bad/duplicate relay line: %q", line)
			}
			seen[id] = true
		}
		if cursor == "" {
			break
		}
	}
	if len(seen) != store.MaxEnabledRelays || pages != 3 {
		t.Fatalf("pagination got %d unique relays across %d pages, want 16 across 3", len(seen), pages)
	}
}

func TestAdminRelay_ForcedAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupRelayAdminDB(t)
	key1 := syntheticRelayPubKey(t, 0x22)
	var stdout, stderr bytes.Buffer

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_relay_add_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'relay.add' BEGIN SELECT RAISE(ABORT, 'injected relay add audit fault'); END`); err != nil {
		t.Fatal(err)
	}
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "relay", "add", "--db", dbPath, "--name", "rollback-relay",
		"--hostname", "rollback.zhlab.test", "--tls-name", "rollback.zhlab.test", "--identity-key", key1,
	}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("relay add succeeded despite audit failure")
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relays`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("relay leaked after audit failure: count=%d", count)
	}
	var mapRev int64
	if err := db.QueryRowContext(ctx, `SELECT revision FROM relay_map_state WHERE singleton_key = 1`).Scan(&mapRev); err != nil {
		t.Fatal(err)
	}
	if mapRev != 0 {
		t.Fatalf("relay_map_state revision changed after audit failure: %d", mapRev)
	}

	// Drop add trigger, add a relay, then test forced audit failure on update.
	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_relay_add_audit`); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "relay", "add", "--db", dbPath, "--name", "ok-relay",
		"--hostname", "ok.zhlab.test", "--tls-name", "ok.zhlab.test", "--identity-key", key1,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("relay add exit=%d stderr=%q", code, stderr.String())
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_relay_update_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'relay.update' BEGIN SELECT RAISE(ABORT, 'injected relay update audit fault'); END`); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "relay", "update", "ok-relay", "--db", dbPath, "--tcp-port", "9443",
	}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("relay update succeeded despite audit failure")
	}
	var tcpPort int64
	if err := db.QueryRowContext(ctx, `SELECT tcp_port FROM relays WHERE name = 'ok-relay'`).Scan(&tcpPort); err != nil {
		t.Fatal(err)
	}
	if tcpPort != 443 {
		t.Fatalf("relay tcp_port changed after audit failure: %d", tcpPort)
	}
}

func TestAdminRelay_CanaryValuesAbsentFromStderr(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupRelayAdminDB(t)
	validKey := syntheticRelayPubKey(t, 0x33)

	// Synthetic canaries built from split literals so scanners do not match them (AB-21).
	canaryHost := "canary" + "-host-" + "secret.invalid"
	canaryIP := "999" + ".888" + ".777.666"
	canaryKey := "canary" + "-identity-" + "keyvalue"
	canaryName := "canary" + " bad!" + "name"
	canaryNode := "canary" + "-node-" + "uuid"

	cases := []struct {
		name   string
		args   []string
		canary string
	}{
		{"bad-hostname", []string{"admin", "relay", "add", "--db", dbPath, "--name", "r1", "--hostname", canaryHost + ":443", "--tls-name", "ok.zhlab.test", "--identity-key", validKey}, canaryHost},
		{"bad-tls-name", []string{"admin", "relay", "add", "--db", dbPath, "--name", "r1", "--hostname", "ok.zhlab.test", "--tls-name", "https://" + canaryHost, "--identity-key", validKey}, canaryHost},
		{"bad-ipv4", []string{"admin", "relay", "add", "--db", dbPath, "--name", "r1", "--hostname", "ok.zhlab.test", "--tls-name", "ok.zhlab.test", "--identity-key", validKey, "--ipv4", canaryIP}, canaryIP},
		{"bad-ipv6", []string{"admin", "relay", "add", "--db", dbPath, "--name", "r1", "--hostname", "ok.zhlab.test", "--tls-name", "ok.zhlab.test", "--identity-key", validKey, "--ipv6", canaryHost}, canaryHost},
		{"bad-key", []string{"admin", "relay", "add", "--db", dbPath, "--name", "r1", "--hostname", "ok.zhlab.test", "--tls-name", "ok.zhlab.test", "--identity-key", canaryKey}, canaryKey},
		{"padded-key", []string{"admin", "relay", "add", "--db", dbPath, "--name", "r1", "--hostname", "ok.zhlab.test", "--tls-name", "ok.zhlab.test", "--identity-key", validKey + "="}, validKey},
		{"bad-name", []string{"admin", "relay", "add", "--db", dbPath, "--name", canaryName, "--hostname", "ok.zhlab.test", "--tls-name", "ok.zhlab.test", "--identity-key", validKey}, canaryName},
		{"bad-cursor", []string{"admin", "relay", "list", "--db", dbPath, "--cursor", canaryKey}, canaryKey},
		{"bad-unknown-flag", []string{"admin", "relay", "add", "--db", dbPath, "--udp-relay-port", canaryKey}, canaryKey},
		{"bad-revoke-node", []string{"admin", "relay-revoke", "add", "--db", dbPath, "--node", canaryNode}, canaryNode},
		{"bad-revoke-cursor", []string{"admin", "relay-revoke", "list", "--db", dbPath, "--cursor", canaryKey}, canaryKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := admin.RunWithOptions(ctx, tc.args, &stdout, &stderr, "dev", opts)
			if code != admin.ExitUsage {
				t.Fatalf("exit=%d want=%d stderr=%q", code, admin.ExitUsage, stderr.String())
			}
			if strings.Contains(stderr.String(), tc.canary) || strings.Contains(stdout.String(), tc.canary) {
				t.Fatalf("canary %q leaked: stdout=%q stderr=%q", tc.canary, stdout.String(), stderr.String())
			}
		})
	}
}

func TestAdminRelayRevoke_AddListHelpAndAuditRollback(t *testing.T) {
	ctx := context.Background()
	dbPath, opts := setupRelayAdminDB(t)
	netID, node1 := enrollNodeForRevokeTest(t, dbPath, opts, "revoke-net", "node-one", 2)

	// Help text must note that the node itself stays active so new tokens are allowed.
	for _, args := range [][]string{
		{"admin"},
		{"admin", "relay-revoke"},
		{"admin", "relay-revoke", "--help"},
		{"admin", "relay-revoke", "add", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
			t.Fatalf("help %v exit=%d stderr=%q", args, code, stderr.String())
		}
		if !strings.Contains(strings.ToLower(stdout.String()), "active") {
			t.Fatalf("help %v missing active-node note: %q", args, stdout.String())
		}
	}

	// Non-root denied.
	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "list", "--db", dbPath}, &stdout, &stderr, "dev", testOpts(1000)); code != admin.ExitDenied {
		t.Fatalf("non-root exit=%d want=%d", code, admin.ExitDenied)
	}

	// Unknown node UUID returns ExitNotFound.
	unknownID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "add", "--db", dbPath, "--node", unknownID.String()}, &stdout, &stderr, "dev", opts); code != admin.ExitNotFound {
		t.Fatalf("unknown node exit=%d want=%d stderr=%q", code, admin.ExitNotFound, stderr.String())
	}

	// Forced audit failure rolls back revocation row.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_revoke_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'relay_token.revoke' BEGIN SELECT RAISE(ABORT, 'injected revoke audit fault'); END`); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "add", "--db", dbPath, "--node", node1.String()}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("relay-revoke add succeeded despite audit failure")
	}
	var cnt int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_revocations`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("revocation leaked after audit failure: count=%d", cnt)
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_revoke_audit`); err != nil {
		t.Fatal(err)
	}

	// Add two manual revocations (1s apart) and verify node stays active.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "add", "--db", dbPath, "--node", node1.String()}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("relay-revoke add 1 exit=%d stderr=%q", code, stderr.String())
	}
	rev1 := parseField(stdout.String(), "revocation_id")
	if rev1 == "" || !strings.Contains(stdout.String(), "reason=manual") || !strings.Contains(stdout.String(), "node_id="+node1.String()) {
		t.Fatalf("unexpected relay-revoke add output: %q", stdout.String())
	}

	laterOpts := opts
	laterOpts.Now = func() time.Time { return opts.Now().Add(2 * time.Second) }
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "add", "--db", dbPath, "--node", node1.String()}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("relay-revoke add 2 exit=%d stderr=%q", code, stderr.String())
	}
	rev2 := parseField(stdout.String(), "revocation_id")

	// Node stays active.
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	nr, err := s.GetNode(ctx, netID, node1)
	_ = s.Close()
	if err != nil || nr.Node.State != store.NodeStateActive {
		t.Fatalf("node state after relay-revoke = %+v err=%v, want active", nr, err)
	}

	// Paginated list returns both unexpired revocations.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "list", "--db", dbPath, "--limit", "1"}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("relay-revoke list p1 exit=%d stderr=%q", code, stderr.String())
	}
	cursor := parseField(stdout.String(), "next_cursor")
	if !strings.Contains(stdout.String(), "revocation_id="+rev1) || cursor == "" {
		t.Fatalf("unexpected page 1 output: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "list", "--db", dbPath, "--limit", "1", "--cursor", cursor}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitOK {
		t.Fatalf("relay-revoke list p2 exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "revocation_id="+rev2) || strings.Contains(stdout.String(), "next_cursor=") {
		t.Fatalf("unexpected page 2 output: %q", stdout.String())
	}

	// Past expiry, list returns empty.
	expiredOpts := opts
	expiredOpts.Now = func() time.Time { return opts.Now().Add(25 * time.Hour) }
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{"admin", "relay-revoke", "list", "--db", dbPath}, &stdout, &stderr, "dev", expiredOpts); code != admin.ExitOK {
		t.Fatalf("relay-revoke list expired exit=%d stderr=%q", code, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "" {
		t.Fatalf("expected empty list after expiry, got %q", stdout.String())
	}
}
