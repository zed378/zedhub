package filter

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// AB-03/AB-11: checking the last echo field forces the full eight-byte header
// to exist before a granted request can reach the host (P1-09 section 10).
func TestAB03_AB11_InboundEchoHeader(t *testing.T) {
	plan, err := RenderCreateClosedTable("zhlab-unit", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	in := strings.Split(strings.Split(plan, "chain echo_in {")[1], "chain echo_out {")[0]
	for _, protocol := range []string{"icmp", "icmpv6"} {
		if !strings.Contains(in, protocol+" code 0 "+protocol+" sequence >= 0 ") {
			t.Errorf("%s inbound request does not require a complete echo header", protocol)
		}
	}
}

// ADR-043/055 / AB-11: an outbound reply must contain the complete echo
// header even though its permission lookup uses only the address pair.
func TestAB11_OutboundReplyRequiresEchoHeader(t *testing.T) {
	plan, err := RenderCreateClosedTable("zhlab-unit", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"icmp", "icmpv6"} {
		want := protocol + " type echo-reply " + protocol + " code 0 " + protocol + " sequence >= 0 "
		if !strings.Contains(strings.Split(plan, "chain echo_out {")[1], want) {
			t.Errorf("%s outbound reply does not require a complete echo header", protocol)
		}
	}
}

func TestPlanSafety(t *testing.T) {
	plan, err := RenderCreateClosedTable("zhlab-unit", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"priority -450", "ip frag-off & 0x3fff != 0 counter drop", "ip hdrlength != 5 counter drop", "ip6 nexthdr != { tcp, udp, ipv6-icmp } counter drop", "size 2048", "timeout 5s", "gc-interval 1s", "@grant_out4 add @live4", "@grant_out6 add @live6", "@live4 counter accept", "@live6 counter accept"} {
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
	if _, err := RenderOpenGate("zhlab-unit", "zhlab-wg", MaxGateTimeout+time.Second); err == nil {
		t.Fatal("gate timeout above 24h ceiling accepted")
	}
	if _, err := RenderOpenGate("zhlab-unit", "zhlab-wg", MaxGateTimeout); err != nil {
		t.Fatalf("24h gate timeout rejected: %v", err)
	}
	// AB-10: IPv6 zone IDs (which netip.ParseAddr allows with arbitrary text),
	// unspecified/multicast, self-pairs, and duplicate elements must fail closed.
	zoned := netip.MustParseAddr("fe80::1%eth0; flush ruleset")
	for _, badPolicy := range []admission.FilterPolicy{
		{Self6: []netip.Addr{zoned}},
		{Peer6: []netip.Addr{zoned}},
		{Peer4: []netip.Addr{netip.MustParseAddr("0.0.0.0")}},
		{Peer6: []netip.Addr{netip.MustParseAddr("ff02::1")}},
		{Peer4: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.2")}},
		{GrantIn4: []admission.AddressPair4{{Src: netip.MustParseAddr("100.64.0.1"), Dst: netip.MustParseAddr("100.64.0.1")}}},
		{GrantOut6: []admission.AddressPair6{{Src: zoned, Dst: netip.MustParseAddr("fd00:db8::2")}}},
	} {
		if _, err := RenderReplaceSets("zhlab-unit", badPolicy); err == nil {
			t.Fatalf("unsafe filter policy accepted: %+v", badPolicy)
		}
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
	f.Fuzz(func(t *testing.T, b []byte) {
		snap, err := ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg")
		if err != nil {
			return
		}
		if snap == nil || snap.TableName != "zhlab-smoke" || len(snap.GateOpen) > 1 ||
			len(snap.Self4) > 1 || len(snap.Self6) > 1 ||
			len(snap.Peer4) > 49 || len(snap.Peer6) > 49 ||
			len(snap.GrantIn4) > 49 || len(snap.GrantIn6) > 49 ||
			len(snap.GrantOut4) > 49 || len(snap.GrantOut6) > 49 ||
			snap.Live4Count > LiveSetMaxEntriesPerFamily || snap.Live6Count > LiveSetMaxEntriesPerFamily {
			t.Fatalf("verified readback violated bounds: %+v", snap)
		}
	})
}
