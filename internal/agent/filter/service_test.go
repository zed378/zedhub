package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

func permission(src, dst string, from, to uint16) admission.ServicePermission {
	return admission.ServicePermission{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Ports: admission.PortRange{From: from, To: to}}
}

// ADR-204: an update of the policy must not cut allowed connections, while a
// start or a stop forgets every flow.
func TestAB11_FlowsSurviveOnlyPolicyUpdates(t *testing.T) {
	replace, err := RenderReplaceSets("zhlab-unit", fixturePolicy())
	if err != nil {
		t.Fatal(err)
	}
	flush, err := RenderFlushLiveSets("zhlab-unit")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range flowSetNames {
		if strings.Contains(replace, name) {
			t.Errorf("policy update touches %s", name)
		}
		if !strings.Contains(flush, "flush set inet zhlab-unit "+name+"\n") {
			t.Errorf("flush leaves %s", name)
		}
	}
	for _, set := range serviceSets(admission.FilterPolicy{}) {
		at := strings.Index(replace, "flush set inet zhlab-unit "+set.name+"\n")
		if at < 0 || strings.Index(replace, "add element inet zhlab-unit "+set.name+" ") < at {
			t.Errorf("%s is not flushed before it is filled", set.name)
		}
	}
}

func TestAB10_ServicePermissionRefusals(t *testing.T) {
	const a4, b4, a6, b6 = "100.64.0.1", "100.64.0.2", "fd00:db8::1", "fd00:db8::2"
	many := make([]admission.ServicePermission, MaxServicePermissions+1)
	for i := range many {
		many[i] = permission(a4, b4, uint16(2*i+1), uint16(2*i+1)) // #nosec G115 -- below 65535.
	}
	for name, policy := range map[string]admission.FilterPolicy{
		"port zero":          {TCPIn4: []admission.ServicePermission{permission(a4, b4, 0, 5)}},
		"reversed range":     {UDPIn4: []admission.ServicePermission{permission(a4, b4, 6, 5)}},
		"duplicate":          {TCPOut4: []admission.ServicePermission{permission(a4, b4, 5, 5), permission(a4, b4, 5, 5)}},
		"overlap":            {TCPOut6: []admission.ServicePermission{permission(a6, b6, 5, 9), permission(a6, b6, 9, 12)}},
		"self pair":          {UDPOut4: []admission.ServicePermission{permission(a4, a4, 5, 5)}},
		"IPv6 in IPv4 set":   {TCPIn4: []admission.ServicePermission{permission(a6, b6, 5, 5)}},
		"IPv4 in IPv6 set":   {UDPIn6: []admission.ServicePermission{permission(a4, b4, 5, 5)}},
		"zone as nft syntax": {TCPIn6: []admission.ServicePermission{permission("fe80::1%x; flush ruleset", b6, 5, 5)}},
		"unspecified source": {TCPIn4: []admission.ServicePermission{permission("0.0.0.0", b4, 5, 5)}},
		"too many":           {TCPIn4: many},
	} {
		if script, err := RenderReplaceSets("zhlab-unit", policy); !errors.Is(err, ErrTransactionFailed) || script != "" {
			t.Errorf("%s: script %d bytes, err %v", name, len(script), err)
		}
	}
	if _, err := RenderReplaceSets("zhlab-unit", admission.FilterPolicy{TCPIn4: many[:MaxServicePermissions]}); err != nil {
		t.Fatalf("largest set refused: %v", err)
	}
}

func readServiceSnapshot(t *testing.T) *TableSnapshot {
	t.Helper()
	snap, err := ParseAndVerifyTableJSON(readFixture(t, "live"), "zhlab-smoke", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestAB11_ReadbackComparesEveryServiceSet(t *testing.T) {
	snap := readServiceSnapshot(t)
	if snap.FlowCount != 6 {
		t.Fatalf("flows = %d", snap.FlowCount)
	}
	want := fixturePolicy()
	if err := VerifyStaticSets(snap, want, "zhlab-wg"); err != nil {
		t.Fatal(err)
	}
	for i, set := range serviceSets(want) {
		for change, entries := range map[string][]admission.ServicePermission{
			"missing": set.entries[1:],
			"wider":   append([]admission.ServicePermission{{Src: set.entries[0].Src, Dst: set.entries[0].Dst, Ports: admission.PortRange{From: set.entries[0].Ports.From, To: set.entries[0].Ports.To + 1}}}, set.entries[1:]...),
		} {
			p := fixturePolicy()
			*[]*[]admission.ServicePermission{&p.TCPIn4, &p.TCPIn6, &p.TCPOut4, &p.TCPOut6, &p.UDPIn4, &p.UDPIn6, &p.UDPOut4, &p.UDPOut6}[i] = entries
			if VerifyStaticSets(snap, p, "zhlab-wg") == nil {
				t.Errorf("%s with a %s entry verified", set.name, change)
			}
		}
	}
}

// Every part of every TCP and UDP rule matters: a kernel that reports a rule
// without one of its expressions is not the reviewed plan.
func TestAB10_AB11_ReadbackRefusesEachWeakenedServiceRule(t *testing.T) {
	var root map[string][]map[string]map[string]any
	load := func() {
		root = nil
		if err := json.Unmarshal(readFixture(t, "closed"), &root); err != nil {
			t.Fatal(err)
		}
	}
	load()
	cases := 0
	for i, entry := range root["nftables"] {
		rule, ok := entry["rule"]
		if !ok {
			continue
		}
		chain, _ := rule["chain"].(string)
		if !strings.HasPrefix(chain, "tcp_") && !strings.HasPrefix(chain, "udp_") && !strings.HasSuffix(chain, "_filter") && !strings.HasSuffix(chain, "_frag") {
			continue
		}
		for j := range rule["expr"].([]any) {
			load()
			weak := root["nftables"][i]["rule"]
			weak["expr"] = slices.Delete(weak["expr"].([]any), j, j+1)
			raw, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) {
				t.Errorf("%s rule %d without expression %d accepted: %v", chain, i, j, err)
			}
			cases++
		}
	}
	if cases < 150 {
		t.Fatalf("only %d expressions tried", cases)
	}
}

func TestReadbackRefusesMalformedServiceAndFlowElements(t *testing.T) {
	raw := readFixture(t, "live")
	for name, change := range map[string][2]string{
		"port zero":        {`"100.64.0.1", 443]`, `"100.64.0.1", 0]`},
		"port too large":   {`"100.64.0.1", 443]`, `"100.64.0.1", 65536]`},
		"port as text":     {`"100.64.0.1", 443]`, `"100.64.0.1", "443"]`},
		"reversed range":   {`{"range": [8000, 8010]}`, `{"range": [8010, 8000]}`},
		"half a range":     {`{"range": [8000, 8010]}`, `{"range": [8000]}`},
		"unknown range":    {`{"range": [8000, 8010]}`, `{"range": [8000, 8010], "x": 1}`},
		"prefix":           {`{"range": [8000, 8010]}`, `{"prefix": [8000, 8010]}`},
		"overlap":          {`{"range": [8000, 8010]}`, `{"range": [443, 8010]}`},
		"flow port":        {`"100.64.0.1", 40000,`, `"100.64.0.1", 70000,`},
		"flow family":      {`"100.64.0.1", 40000,`, `"fd00:db8::1", 40000,`},
		"flow kept longer": {`"timeout": 7440, "expires"`, `"timeout": 7441, "expires"`},
	} {
		changed := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(changed, raw) {
			t.Fatalf("%s: change not applied", name)
		}
		if _, err := ParseAndVerifyTableJSON(changed, "zhlab-smoke", "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestAB10_SingleSetReadback(t *testing.T) {
	const table, ifname = "zhlab-smoke", "zhlab-wg"
	if _, err := parseAndVerifyStructureJSON(readFixture(t, "structure"), table, ifname); err != nil {
		t.Fatal(err)
	}
	if _, err := parseAndVerifyStructureJSON(readFixture(t, "sets"), table, ifname); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("a structure listing with elements passed: %v", err)
	}
	for name, elements := range map[string]int{"tcp_in4": 2, "tcp_out6": 1, "gate_open": 1, "exit_in4": 2, "exit_out6": 2, "exit_deny4": 7, "exit_deny6": 5} {
		raw := readFixture(t, "set-"+name)
		set, err := parseAndVerifySetJSON(raw, table, ifname, name)
		if err != nil || len(set.Elem) != elements {
			t.Fatalf("%s: %d elements, %v", name, len(set.Elem), err)
		}
		for change, bad := range map[string][]byte{
			"empty":         nil,
			"truncated":     raw[:len(raw)/2],
			"other table":   bytes.Replace(raw, []byte(table), []byte("zhlab-other"), 1),
			"other size":    bytes.Replace(raw, []byte(`"size": `), []byte(`"size": 1`), 1),
			"other version": bytes.Replace(raw, []byte("1.1.6"), []byte("1.1.7"), 1),
			"unknown field": bytes.Replace(raw, []byte(`"family"`), []byte(`"auto-merge": true, "family"`), 1),
		} {
			if _, err := parseAndVerifySetJSON(bad, table, ifname, name); !errors.Is(err, ErrReadbackMismatch) {
				t.Errorf("%s with %s accepted: %v", name, change, err)
			}
		}
		// A listing of the wrong set must not pass for an empty set.
		if _, err := parseAndVerifySetJSON(raw, table, ifname, "udp_in4"); !errors.Is(err, ErrReadbackMismatch) {
			t.Errorf("%s passed as udp_in4: %v", name, err)
		}
	}
}

func TestAB10_AB11_ManagerReadsServiceSetsButNeverFlows(t *testing.T) {
	ctx := context.Background()
	m, dir := testNFTManager(t, "live")
	m.owned = true
	before := helperCalls(t, dir)
	if _, err := m.VerifyStaticSets(ctx, fixturePolicy(), "zhlab-wg"); err != nil {
		t.Fatal(err)
	}
	calls := strings.TrimPrefix(helperCalls(t, dir), before)
	for _, name := range staticSetNames() {
		if !strings.Contains(calls, "-j list set inet zhlab-smoke "+name+"\n") {
			t.Errorf("%s was not read", name)
		}
	}
	if strings.Contains(calls, "flow") || strings.Contains(calls, "fin") {
		t.Errorf("flows were listed: %q", calls)
	}
	for _, change := range [][2]string{
		{`{"range": [8000, 8010]}`, `{"range": [8000, 8011]}`},
		{`"100.64.0.3", 22]`, `"100.64.0.3", 23]`},
	} {
		raw := readFixture(t, "live")
		changed := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(raw, changed) {
			t.Fatal("change not applied")
		}
		if err := os.WriteFile(filepath.Join(dir, "state"), changed, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := m.VerifyStaticSets(ctx, fixturePolicy(), "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) {
			t.Errorf("another permission in the kernel verified: %v", err)
		}
	}
}

func TestAB10_AB21_ReadbackElementDetails(t *testing.T) {
	// nft never lists one port as a range, so this is not its output.
	element := map[string]any{"concat": []any{"100.64.0.1", "100.64.0.2", map[string]any{"range": []any{json.Number("80"), json.Number("80")}}}}
	if _, err := decodeServiceElements("tcp_in4", []any{element}); !errors.Is(err, ErrReadbackMismatch) {
		t.Errorf("one port as a range accepted: %v", err)
	}
	_, err := parseAddrSetElems([]json.RawMessage{json.RawMessage(`"fd00::77"`)}, true)
	if !errors.Is(err, ErrReadbackMismatch) || strings.Contains(err.Error(), "fd00") {
		t.Errorf("error for a wrong address: %v", err)
	}
}

// AB-10: one listing without an answer makes the whole outcome unknown (ADR-055).
func TestAB10_ReadbackStopsAtTheFirstUnknownOutcome(t *testing.T) {
	m, dir := testNFTManager(t, "closed")
	if err := m.EnsureClosedTable(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	helperMode(t, dir, "sleep")
	m.timeout = 200 * time.Millisecond
	before := helperCalls(t, dir)
	if _, err := m.VerifyStaticSets(context.Background(), admission.FilterPolicy{}, ""); !errors.Is(err, ErrTransactionUnknownOutcome) {
		t.Fatalf("timed out readback: %v", err)
	}
	if n := strings.Count(strings.TrimPrefix(helperCalls(t, dir), before), " list "); n > maxParallelListings {
		t.Fatalf("%d listings started, want none after the first failures", n)
	}
	before = helperCalls(t, dir)
	if err := m.CloseGate(context.Background()); !errors.Is(err, ErrTransactionUnknownOutcome) {
		t.Fatalf("operation after an unknown outcome: %v", err)
	}
	if helperCalls(t, dir) != before {
		t.Fatal("nft ran after an unknown outcome")
	}
}

// The scripts are compared as a whole, so a changed rule is visible without a
// Linux kernel. The packet tests and the readback model decide whether a change
// is right. ZEDHUB_UPDATE_GOLDEN=1 writes the files again.
func TestAB11_ScriptsMatchTheReviewedText(t *testing.T) {
	create, err := RenderCreateClosedTable("zhlab-smoke", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	replace, err := RenderReplaceSets("zhlab-smoke", fixturePolicy())
	if err != nil {
		t.Fatal(err)
	}
	nat, err := renderNAT("zhlab-smoke_nat", "zhlab-wg", fixturePolicy())
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{"create.nft": create, "replace.nft": replace, "nat.nft": nat} {
		path := filepath.Join("testdata", name)
		if os.Getenv("ZEDHUB_UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(path, []byte(script), 0600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if script != string(want) {
			t.Errorf("%s differs from the reviewed script", name)
		}
	}
}
