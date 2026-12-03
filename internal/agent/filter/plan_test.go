package filter

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

func TestPlanSafety(t *testing.T) {
	plan, err := RenderCreateClosedTable("zhlab-unit", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"priority -450", "ip frag-off & 0x3fff != 0 counter drop", "ip6 nexthdr != ipv6-icmp counter drop", "size 2048", "timeout 5s", "gc-interval 1s", "@grant_out4 add @live4", "@grant_out6 add @live6", "@live4 counter accept", "@live6 counter accept"} {
		if !strings.Contains(plan, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"flush ruleset", "ct state", "update @live", "add element"} {
		if strings.Contains(plan, bad) {
			t.Errorf("unsafe plan: %s", bad)
		}
	}
	for _, name := range []string{"", "x; flush ruleset", "x\n", strings.Repeat("a", 65)} {
		if _, err := RenderCreateClosedTable(name, "zhlab-wg"); err == nil {
			t.Fatal("unsafe name accepted")
		}
	}
	if _, err := RenderOpenGate("zhlab-unit", "zhlab-wg", time.Microsecond); err == nil {
		t.Fatal("submillisecond lease accepted")
	}
	p := admission.FilterPolicy{Peer4: make([]netip.Addr, 50)}
	if _, err := RenderReplaceSets("zhlab-unit", p); err == nil {
		t.Fatal("oversized policy accepted")
	}
	if VerifyStaticSets(&TableSnapshot{GateOpen: []string{"zhlab-wg"}}, admission.FilterPolicy{}, "") == nil {
		t.Fatal("open gate verified closed")
	}
}

func FuzzTableReadback(f *testing.F) {
	f.Add([]byte(`{"nftables":[]}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"nftables":[`))
	for _, name := range []string{"closed", "sets", "open", "live"} {
		f.Add(readFixture(f, name))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg") })
}
