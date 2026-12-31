package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// P1-09: the child implements only a synthetic nft process; it never executes nft.
func init() {
	if dir := os.Getenv("ZEDHUB_U90_NFT_HELPER_DIR"); dir != "" {
		os.Exit(nftHelper(context.Background(), dir, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
}

func nftHelper(ctx context.Context, dir string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	state := filepath.Join(dir, "state")
	mode, _ := os.ReadFile(filepath.Join(dir, "mode"))
	log, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return 2
	}
	defer func() { _ = log.Close() }()
	if _, err = fmt.Fprintln(log, strings.Join(args, " ")); err != nil {
		return 2
	}
	if len(args) > 0 && args[0] == "--version" {
		version, readErr := os.ReadFile(filepath.Join(dir, "version"))
		if errors.Is(readErr, os.ErrNotExist) {
			version = []byte("nftables v1.1.6 (test)\n")
		} else if readErr != nil {
			return 2
		}
		_, _ = stdout.Write(version)
		return 0
	}
	switch string(mode) {
	case "sleep":
		// The parent kills a real child here.
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
		}
		return 1
	case "stdout":
		_, _ = stdout.Write(bytes.Repeat([]byte("x"), MaxNFTReadbackBytes+1))
		return 0
	case "stderr":
		_, _ = stderr.Write(bytes.Repeat([]byte("x"), 8193))
		return 0
	}
	if len(args) == 5 && args[4] == "zhlab-smoke_nat" {
		// The NAT table of fixturePolicy, unless a test stored another listing.
		b, err := os.ReadFile(filepath.Join(dir, "nat"))
		if err != nil {
			return 2
		}
		_, _ = stdout.Write(b)
		return 0
	}
	if len(args) > 0 && args[0] == "-j" {
		b, err := os.ReadFile(state)
		if errors.Is(err, os.ErrNotExist) {
			_, _ = fmt.Fprintln(stderr, "Error: No such file or directory")
			return 1
		}
		if err != nil {
			return 2
		}
		if b, err = helperListing(b, args[1:]); err != nil {
			_, _ = fmt.Fprintln(stderr, "Error: No such file or directory")
			return 1
		}
		if name, ok := strings.CutPrefix(string(mode), "wrong-set:"); ok && strings.HasSuffix(strings.Join(args, " "), "list set inet zhlab-smoke "+name) {
			b = bytes.ReplaceAll(b, []byte(`"`+name+`"`), []byte(`"other"`))
		}
		_, _ = stdout.Write(b)
		return 0
	}
	b, err := io.ReadAll(io.LimitReader(stdin, MaxNFTReadbackBytes+1))
	if err != nil || len(b) > MaxNFTReadbackBytes {
		return 2
	}
	if _, err = log.Write(b); err != nil {
		return 2
	}
	if string(mode) == "fail" {
		_, _ = fmt.Fprintln(stderr, "synthetic-u90-secret-canary")
		return 1
	}
	script := string(b)
	if string(mode) == "keep-gate" && strings.HasPrefix(script, "flush set inet zhlab-smoke gate_open") {
		return 0
	}
	if string(mode) == "vanish-after-live" && strings.Contains(script, "flush set inet zhlab-smoke live6") {
		if err := os.Remove(state); err != nil {
			return 2
		}
		return 0
	}
	// Deleting and creating the table in one script leaves the new table.
	script = strings.TrimPrefix(script, "delete table inet zhlab-smoke\ntable inet zhlab-smoke {")
	if len(script) != len(b) {
		script = "table inet zhlab-smoke {" + script
	}
	if strings.HasPrefix(script, "delete table") {
		if err = os.Remove(state); err != nil {
			return 2
		}
		return 0
	}
	if strings.HasPrefix(script, "table inet") {
		b, err = os.ReadFile(filepath.Join(dir, "closed"))
	} else if strings.Contains(script, "add element") && strings.Contains(script, "gate_open") {
		b, err = os.ReadFile(filepath.Join(dir, "open"))
		if string(mode) == "overlong-open" {
			b = bytes.Replace(b, []byte(`"timeout": 30`), []byte(`"timeout": 31`), 1)
		}
	} else if strings.Contains(script, "flush set") {
		b, err = os.ReadFile(state)
		var root map[string][]map[string]json.RawMessage
		if err == nil {
			err = json.Unmarshal(b, &root)
		}
		if err != nil {
			return 2
		}
		for _, e := range root["nftables"] {
			if raw, ok := e["set"]; ok {
				var set map[string]json.RawMessage
				if err = json.Unmarshal(raw, &set); err != nil {
					return 2
				}
				var name string
				if err = json.Unmarshal(set["name"], &name); err != nil {
					return 2
				}
				if strings.Contains(script, "flush set inet zhlab-smoke "+name+"\n") {
					delete(set, "elem")
				}
				e["set"], err = json.Marshal(set)
				if err != nil {
					return 2
				}
			}
		}
		b, err = json.Marshal(root)
	}
	if err != nil {
		return 2
	}
	if err = os.WriteFile(state, b, 0600); err != nil {
		return 2
	}
	// AB-10: a committed gate-open can fail acknowledgement through bounded
	// output handling even though the child has exited and been reaped.
	if strings.Contains(script, "add element") && strings.Contains(script, "gate_open") {
		switch string(mode) {
		case "open-stdout-overflow":
			_, _ = stdout.Write(bytes.Repeat([]byte("x"), MaxNFTReadbackBytes+1))
		case "open-stderr-overflow":
			_, _ = stderr.Write(bytes.Repeat([]byte("x"), 8193))
		}
	}
	return 0
}

// helperListing cuts the stored table listing down to what the command asks for:
// "-t list table" has no elements, "list set" has only that set.
func helperListing(b []byte, args []string) ([]byte, error) {
	terse := len(args) > 0 && args[0] == "-t"
	single := ""
	if len(args) == 5 && args[0] == "list" && args[1] == "set" {
		single = args[4]
	}
	var root map[string][]map[string]map[string]json.RawMessage
	if (!terse && single == "") || json.Unmarshal(b, &root) != nil {
		return b, nil
	}
	var kept []map[string]map[string]json.RawMessage
	found := false
	for _, entry := range root["nftables"] {
		set, isSet := entry["set"]
		if isSet && terse {
			delete(set, "elem")
		}
		named := isSet && string(set["name"]) == `"`+single+`"`
		found = found || named
		if _, isMeta := entry["metainfo"]; terse || isMeta || named {
			kept = append(kept, entry)
		}
	}
	if single != "" && !found {
		return nil, os.ErrNotExist
	}
	return json.Marshal(map[string]any{"nftables": kept})
}

func TestAB10_ManagerRejectsUnsupportedNFTVersionBeforeMutation(t *testing.T) {
	m, dir := testNFTManager(t, "")
	const reportedVersion = "nftables v1.2.0 private-diagnostic-canary\n"
	if err := os.WriteFile(filepath.Join(dir, "version"), []byte(reportedVersion), 0600); err != nil {
		t.Fatal(err)
	}

	err := m.EnsureClosedTable(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "unsupported nftables version") {
		t.Fatalf("unsupported version error = %v", err)
	}
	if strings.Contains(err.Error(), "private-diagnostic-canary") {
		t.Fatal("version diagnostic included raw command output")
	}
	calls := helperCalls(t, dir)
	if !strings.Contains(calls, "--version") {
		t.Fatalf("version was not checked: %q", calls)
	}
	if strings.Contains(calls, "-f -") {
		t.Fatalf("ruleset write attempted after version refusal: %q", calls)
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state created after version refusal: %v", err)
	}
}

// testNFTManager runs the synthetic nft inside the test, because a readback
// takes many calls. testNFTProcess starts it as a real child.
func testNFTManager(t *testing.T, fixture string) (*nftManager, string) {
	t.Helper()
	m, dir := testNFTProcess(t, fixture)
	m.run = func(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, args []string) (bool, error) {
		if code := nftHelper(ctx, dir, args, stdin, stdout, stderr); code != 0 {
			return true, fmt.Errorf("exit status %d", code)
		}
		return true, nil
	}
	return m, dir
}

func testNFTProcess(t *testing.T, fixture string) (*nftManager, string) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"closed", "open", "live", "nat"} {
		if err := os.WriteFile(filepath.Join(dir, name), readFixture(t, name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if fixture != "" {
		if err := os.WriteFile(filepath.Join(dir, "state"), readFixture(t, fixture), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ZEDHUB_U90_NFT_HELPER_DIR", dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	m, err := newNFTManager(Config{TableName: "zhlab-smoke", InterfaceName: "zhlab-wg", NFTBinary: exe, TransactionTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return m, dir
}

func helperMode(t *testing.T, dir, mode string) {
	t.Helper()
	// Windows keeps the file of a just-killed helper mapped for a moment, so retry.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := os.WriteFile(filepath.Join(dir, "mode"), []byte(mode), 0600)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func helperCalls(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "calls"))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// AB-10: matching rules are not proof of protected enrollment/state ownership.
func TestAB10_ManagerRefusesUnownedDeletion(t *testing.T) {
	m, dir := testNFTManager(t, "closed")
	if err := m.DeleteTable(context.Background()); !errors.Is(err, ErrOwnershipCollision) {
		t.Fatalf("unowned delete: %v", err)
	}
	if strings.Contains(helperCalls(t, dir), "delete table") {
		t.Fatal("foreign table deletion attempted")
	}
}

func TestAB10_ManagerRejectsUnownedMutation(t *testing.T) {
	for _, operation := range []string{"ensure", "close", "flush", "replace", "open"} {
		t.Run(operation, func(t *testing.T) {
			m, dir := testNFTManager(t, "closed")
			var err error
			switch operation {
			case "ensure":
				err = m.EnsureClosedTable(context.Background(), false)
			case "close":
				err = m.CloseGate(context.Background())
			case "flush":
				err = m.FlushLiveSets(context.Background())
			case "replace":
				err = m.ReplaceSets(context.Background(), fixturePolicy())
			case "open":
				err = m.OpenGate(context.Background(), 30*time.Second)
			}
			if !errors.Is(err, ErrOwnershipCollision) {
				t.Fatalf("unowned %s: %v", operation, err)
			}
			if strings.Contains(helperCalls(t, dir), "-f -") {
				t.Fatal("foreign table mutation attempted")
			}
		})
	}
}

// AB-10: cancellation must be checked before a subprocess can commit changes.
func TestAB10_ManagerCancelledContextDoesNotStartChild(t *testing.T) {
	m, dir := testNFTManager(t, "closed")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := m.runNFT(ctx, nil, "-j", "list", "table", "inet", "zhlab-smoke")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	if helperCalls(t, dir) != "" {
		t.Fatal("cancelled request started a subprocess")
	}
}

func TestAB04_ManagerBoundsBothOutputStreams(t *testing.T) {
	for _, mode := range []string{"stdout", "stderr"} {
		t.Run(mode, func(t *testing.T) {
			m, dir := testNFTProcess(t, "closed")
			helperMode(t, dir, mode)
			out, stderr, err := m.runNFT(context.Background(), nil, "-j")
			if !errors.Is(err, ErrReadbackMismatch) {
				t.Fatalf("unbounded %s accepted: %v", mode, err)
			}
			if len(out) > MaxNFTReadbackBytes || len(stderr) > 8192 {
				t.Fatal("unbounded retained output")
			}
		})
	}
}

// AB-10: an unknown writer must be reaped and cannot be followed by another writer.
func TestAB10_ManagerUnknownOutcomeBlocksWriters(t *testing.T) {
	m, dir := testNFTProcess(t, "closed")
	if err := m.EnsureClosedTable(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	helperMode(t, dir, "sleep")
	m.timeout = 100 * time.Millisecond
	script, err := RenderFlushLiveSets("zhlab-smoke")
	if err != nil {
		t.Fatal(err)
	}
	err = m.applyLocked(context.Background(), script)
	if !errors.Is(err, ErrTransactionUnknownOutcome) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
	calls := helperCalls(t, dir)
	helperMode(t, dir, "")
	m.timeout = 3 * time.Second
	if err := m.OpenGate(context.Background(), 30*time.Second); !errors.Is(err, ErrTransactionUnknownOutcome) {
		t.Fatalf("writer after unknown outcome: %v", err)
	}
	if helperCalls(t, dir) != calls {
		t.Fatal("another subprocess started before link isolation")
	}
}

func TestAB10_ManagerRestartClearsGateAndLiveState(t *testing.T) {
	m, _ := testNFTManager(t, "live")
	if err := m.EnsureClosedTable(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	snap, err := m.VerifyStaticSets(context.Background(), fixturePolicy(), "")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Live4Count != 0 || snap.Live6Count != 0 {
		t.Fatal("restart retained live requests")
	}
	if err = m.DeleteTable(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestAB10_ManagerRejectsAlteredOwnedTable(t *testing.T) {
	for _, operation := range []string{"ensure", "close", "flush", "replace", "open", "delete"} {
		t.Run(operation, func(t *testing.T) {
			m, dir := testNFTManager(t, "closed")
			if err := m.EnsureClosedTable(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			altered := bytes.Replace(readFixture(t, "closed"), []byte(`"drop": null`), []byte(`"accept": null`), 1)
			if err := os.WriteFile(filepath.Join(dir, "state"), altered, 0600); err != nil {
				t.Fatal(err)
			}
			before := helperCalls(t, dir)
			var err error
			switch operation {
			case "ensure":
				err = m.EnsureClosedTable(context.Background(), true)
			case "close":
				err = m.CloseGate(context.Background())
			case "flush":
				err = m.FlushLiveSets(context.Background())
			case "replace":
				err = m.ReplaceSets(context.Background(), fixturePolicy())
			case "open":
				err = m.OpenGate(context.Background(), 30*time.Second)
			case "delete":
				err = m.DeleteTable(context.Background())
			}
			if err == nil {
				t.Fatal("altered owned table accepted")
			}
			if strings.Contains(strings.TrimPrefix(helperCalls(t, dir), before), "-f -") {
				t.Fatal("altered table mutated instead of requiring isolation")
			}
		})
	}
}

func TestAB10_ManagerFailedGateVerificationClosesGate(t *testing.T) {
	m, dir := testNFTManager(t, "closed")
	if err := m.EnsureClosedTable(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	helperMode(t, dir, "overlong-open")
	if err := m.OpenGate(context.Background(), 30*time.Second); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("overlong gate: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.GateOpen) != 0 {
		t.Fatal("failed gate verification left traffic enabled")
	}
}

func TestAB10_ManagerCreatesClosedOwnedTable(t *testing.T) {
	m, dir := testNFTProcess(t, "")
	if err := m.EnsureClosedTable(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyStaticSets(context.Background(), admission.FilterPolicy{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteTable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("table not deleted: %v", err)
	}
	if err := m.DeleteTable(context.Background()); err != nil {
		t.Fatalf("repeated teardown: %v", err)
	}
}

func TestAB10_AB21_ManagerFailedTransactionPreservesClosedGate(t *testing.T) {
	m, dir := testNFTManager(t, "closed")
	if err := m.EnsureClosedTable(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	helperMode(t, dir, "fail")
	err := m.OpenGate(context.Background(), 30*time.Second)
	if !errors.Is(err, ErrTransactionFailed) {
		t.Fatalf("transaction failure: %v", err)
	}
	if strings.Contains(err.Error(), "synthetic-u90-secret-canary") {
		t.Fatal("nft stderr leaked into diagnostics")
	}
	helperMode(t, dir, "")
	if _, err := m.VerifyStaticSets(context.Background(), admission.FilterPolicy{}, ""); err != nil {
		t.Fatal(err)
	}
}

// AB-10: disappearing state after restart writes is an error, not a nil snapshot.
func TestAB10_ManagerRestartMissingTableFailsClosed(t *testing.T) {
	m, dir := testNFTManager(t, "closed")
	helperMode(t, dir, "vanish-after-live")
	if err := m.EnsureClosedTable(context.Background(), true); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("missing restart table: %v", err)
	}
}

// AB-10: OpenGate refuses a TTL exceeding the ADR-045 24h ceiling before invoking nft.
func TestAB10_ManagerRejectsOverlongOpenTTL(t *testing.T) {
	m, dir := testNFTManager(t, "closed")
	if err := m.EnsureClosedTable(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	before := helperCalls(t, dir)
	if err := m.OpenGate(context.Background(), MaxGateTimeout+time.Second); !errors.Is(err, ErrTransactionFailed) {
		t.Fatalf("overlong open ttl: %v", err)
	}
	if helperCalls(t, dir) != before {
		t.Fatal("overlong open ttl invoked nft")
	}
}

// readbackCount counts readbacks by their one listing of the whole table.
func readbackCount(calls string) int {
	n := 0
	for _, line := range strings.Split(calls, "\n") {
		if strings.HasPrefix(line, "-j -t list table ") {
			n++
		}
	}
	return n
}

// ADR-140 option C: right after a successful empty-gate verification, opening the
// gate needs no second pre-open readback (it would only repeat the same check).
// The post-open readback stays (ADR-055).
func TestAB10_OpenGateSkipsRedundantReadbackAfterVerify(t *testing.T) {
	plainMgr, plainDir := testNFTManager(t, "")
	if err := plainMgr.EnsureClosedTable(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	before := helperCalls(t, plainDir)
	if err := plainMgr.OpenGate(context.Background(), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	plain := readbackCount(strings.TrimPrefix(helperCalls(t, plainDir), before))

	m, dir := testNFTManager(t, "")
	if err := m.EnsureClosedTable(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyStaticSets(context.Background(), admission.FilterPolicy{}, ""); err != nil {
		t.Fatal(err)
	}
	before = helperCalls(t, dir)
	if err := m.OpenGate(context.Background(), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	verified := readbackCount(strings.TrimPrefix(helperCalls(t, dir), before))
	if plain != 2 || verified != 1 {
		t.Fatalf("readbacks around OpenGate: plain=%d after-verify=%d, want 2 and 1", plain, verified)
	}
}

// Any ruleset write between the verification and the open voids it: the second
// open must read back first and refuse because the gate is already open.
func TestAB10_OpenGateShortcutVoidedByIntermediateWrite(t *testing.T) {
	m, dir := testNFTManager(t, "")
	if err := m.EnsureClosedTable(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyStaticSets(context.Background(), admission.FilterPolicy{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenGate(context.Background(), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	before := helperCalls(t, dir)
	if err := m.OpenGate(context.Background(), 30*time.Second); err == nil {
		t.Fatal("OpenGate accepted an already open gate")
	}
	if got := readbackCount(strings.TrimPrefix(helperCalls(t, dir), before)); got < 1 {
		t.Fatalf("no pre-open readback ran (%d)", got)
	}
	if strings.Contains(strings.TrimPrefix(helperCalls(t, dir), before), "-f -") {
		t.Fatal("a second open wrote to the ruleset")
	}
}

// ADR-140 option C: CloseGate already read the structure and the empty gate, so
// ReplaceSets need not read them again. Any other operation in between, or a
// failed close, brings that readback back.
func TestAB10_ReplaceSetsReadsBackUnlessTheGateWasJustClosed(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		between func(t *testing.T, m *nftManager, dir string)
		want    int
	}{
		{"close", func(*testing.T, *nftManager, string) {}, 0},
		{"replace", func(t *testing.T, m *nftManager, _ string) {
			if err := m.ReplaceSets(ctx, admission.FilterPolicy{}); err != nil {
				t.Fatal(err)
			}
		}, 1},
		{"flush live", func(t *testing.T, m *nftManager, _ string) {
			if err := m.FlushLiveSets(ctx); err != nil {
				t.Fatal(err)
			}
		}, 1},
		{"verify", func(t *testing.T, m *nftManager, _ string) {
			if _, err := m.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); err != nil {
				t.Fatal(err)
			}
		}, 1},
		{"failed close", func(t *testing.T, m *nftManager, dir string) {
			helperMode(t, dir, "fail")
			if err := m.CloseGate(ctx); err == nil {
				t.Fatal("close passed")
			}
			helperMode(t, dir, "")
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, dir := testNFTManager(t, "")
			if err := m.EnsureClosedTable(ctx, false); err != nil {
				t.Fatal(err)
			}
			if err := m.CloseGate(ctx); err != nil {
				t.Fatal(err)
			}
			tc.between(t, m, dir)
			before := helperCalls(t, dir)
			if err := m.ReplaceSets(ctx, admission.FilterPolicy{}); err != nil {
				t.Fatal(err)
			}
			if got := readbackCount(strings.TrimPrefix(helperCalls(t, dir), before)); got != tc.want {
				t.Fatalf("readbacks = %d, want %d", got, tc.want)
			}
		})
	}
}

// AB-10: a listing that is not the wanted set must not pass for an empty one.
func TestAB10_ManagerRefusesTheListingOfAnotherSet(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(*nftManager) error{
		"gate_open": func(m *nftManager) error { return m.CloseGate(ctx) },
		"udp_in6": func(m *nftManager) error {
			_, err := m.VerifyStaticSets(ctx, admission.FilterPolicy{}, "")
			return err
		},
	} {
		m, dir := testNFTManager(t, "")
		if err := m.EnsureClosedTable(ctx, false); err != nil {
			t.Fatal(err)
		}
		if err := call(m); err != nil {
			t.Fatal(err)
		}
		if err := m.CloseGate(ctx); err != nil {
			t.Fatal(err)
		}
		helperMode(t, dir, "wrong-set:"+name)
		if err := call(m); !errors.Is(err, ErrReadbackMismatch) {
			t.Errorf("%s: %v", name, err)
		}
		if m.proof != proofNone {
			t.Errorf("%s: a failed check left a proof", name)
		}
	}
}

// AB-10: only the readback of the flush itself is wrong here; the structure
// check before it does pass.
func TestAB10_CloseGateChecksTheListingAfterTheFlush(t *testing.T) {
	m, dir := testNFTManager(t, "")
	if err := m.EnsureClosedTable(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	helperMode(t, dir, "wrong-set:gate_open")
	if err := m.closeGateLocked(context.Background()); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("wrong listing after the flush: %v", err)
	}
}

// AB-10: an acknowledged flush that left the gate open is a failure.
func TestAB10_CloseGateRefusesAGateThatStaysOpen(t *testing.T) {
	ctx := context.Background()
	m, dir := testNFTManager(t, "")
	if err := m.EnsureClosedTable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenGate(ctx, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	helperMode(t, dir, "keep-gate")
	if err := m.CloseGate(ctx); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("gate still open: %v", err)
	}
	if m.proof != proofNone {
		t.Fatal("a failed close left a proof")
	}
}

// AB-10: a verified open gate is no reason to skip the check before an open.
func TestAB10_OpenGateRefusesAGateVerifiedOpen(t *testing.T) {
	ctx := context.Background()
	m, _ := testNFTManager(t, "")
	if err := m.EnsureClosedTable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenGate(ctx, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyStaticSets(ctx, fixturePolicy(), "zhlab-wg"); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenGate(ctx, 30*time.Second); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("second open: %v", err)
	}
}

// An open gate is refused when it was opened after the close.
func TestAB10_ReplaceSetsRefusesAGateOpenedAfterTheClose(t *testing.T) {
	ctx := context.Background()
	m, _ := testNFTManager(t, "")
	if err := m.EnsureClosedTable(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := m.CloseGate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenGate(ctx, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := m.ReplaceSets(ctx, admission.FilterPolicy{}); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("replace with an open gate: %v", err)
	}
}

// A close after the verification also voids it.
func TestAB10_OpenGateReadsBackAgainAfterClose(t *testing.T) {
	m, dir := testNFTManager(t, "")
	if err := m.EnsureClosedTable(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyStaticSets(context.Background(), admission.FilterPolicy{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.CloseGate(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := helperCalls(t, dir)
	if err := m.OpenGate(context.Background(), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := readbackCount(strings.TrimPrefix(helperCalls(t, dir), before)); got != 2 {
		t.Fatalf("readbacks after an intermediate close = %d, want 2", got)
	}
}

// AB-10/AB-11: a failed verification supersedes an earlier successful one;
// ADR-055 must not permit a later open to skip the newly failed readback.
func TestAB10_AB11_OpenGateShortcutVoidedByFailedVerification(t *testing.T) {
	for _, state := range []string{"absent", "malformed", "open"} {
		t.Run(state, func(t *testing.T) {
			m, dir := testNFTManager(t, "")
			ctx := context.Background()
			if err := m.EnsureClosedTable(ctx, false); err != nil {
				t.Fatal(err)
			}
			if _, err := m.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "state")
			switch state {
			case "absent":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "open":
				if err := os.WriteFile(path, readFixture(t, "open"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := m.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); !errors.Is(err, ErrReadbackMismatch) {
				t.Fatalf("verification of %s state: %v", state, err)
			}
			before := helperCalls(t, dir)
			if err := m.OpenGate(ctx, 30*time.Second); !errors.Is(err, ErrReadbackMismatch) {
				t.Errorf("open after failed %s verification: %v", state, err)
			}
			if strings.Contains(strings.TrimPrefix(helperCalls(t, dir), before), "-f -") {
				t.Fatal("failed verification was followed by a gate-open transaction")
			}
		})
	}
}

// ADR-055 / AB-10: even a failure before the first ruleset write invalidates
// earlier verification; a later open must reject the damaged table before writing.
func TestAB10_OpenGateShortcutVoidedByFailedOperation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		run  func(*nftManager) error
		want error
	}{
		{"ensure", func(m *nftManager) error { return m.EnsureClosedTable(ctx, true) }, ErrReadbackMismatch},
		{"close", func(m *nftManager) error { return m.CloseGate(ctx) }, ErrReadbackMismatch},
		{"flush", func(m *nftManager) error { return m.FlushLiveSets(ctx) }, ErrReadbackMismatch},
		{"replace", func(m *nftManager) error { return m.ReplaceSets(ctx, fixturePolicy()) }, ErrReadbackMismatch},
		{"delete", func(m *nftManager) error { return m.DeleteTable(ctx) }, ErrReadbackMismatch},
		{"refusal-close", func(m *nftManager) error { return m.CloseGateOnVersionRefusal(ctx) }, ErrTransactionFailed},
		{"invalid-open", func(m *nftManager) error { return m.OpenGate(ctx, MaxGateTimeout+time.Second) }, ErrTransactionFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, dir := testNFTManager(t, "closed")
			if err := m.EnsureClosedTable(ctx, true); err != nil {
				t.Fatal(err)
			}
			if _, err := m.VerifyStaticSets(ctx, admission.FilterPolicy{}, ""); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "state")
			if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			before := helperCalls(t, dir)
			if err := tc.run(m); !errors.Is(err, tc.want) {
				t.Fatalf("failed %s: %v, want %v", tc.name, err, tc.want)
			}
			if strings.Contains(strings.TrimPrefix(helperCalls(t, dir), before), "-f -") {
				t.Fatal("failed operation wrote to the damaged table")
			}
			before = helperCalls(t, dir)
			if err := m.OpenGate(ctx, 30*time.Second); !errors.Is(err, ErrReadbackMismatch) {
				t.Errorf("open after failed %s: %v, want readback mismatch", tc.name, err)
			}
			if strings.Contains(strings.TrimPrefix(helperCalls(t, dir), before), "-f -") {
				t.Fatal("failed operation was followed by a gate-open transaction")
			}
			state, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(state) != "{" {
				t.Fatal("open replaced damaged table state instead of refusing")
			}
		})
	}
}
