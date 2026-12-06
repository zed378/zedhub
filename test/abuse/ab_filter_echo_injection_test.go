package abuse

import (
	"bytes"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/filter"
)

// AB-10/AB-11, ADR-055/056: after a barrier the retained peer/grant must
// not admit a reply from the old live tuple. These are plan/readback tests;
// packet arrival and WireGuard endpoint learning require the Linux lab.
func TestAB10_AB11_FilterStaleEchoInjectionPlan(t *testing.T) {
	plan, err := filter.RenderCreateClosedTable("zhlab-stale", "zhlab-wga")
	if err != nil {
		t.Fatal(err)
	}
	// A visibility or grant-only reply accept, an incomplete tuple, or a missing
	// terminal drop would invalidate S4(c)'s receiving-counter assertion.
	wantEchoIn := `  chain echo_in {
    ip protocol icmp icmp type echo-request icmp code 0 icmp sequence >= 0 ip saddr . ip daddr @grant_in4 counter accept
    ip protocol icmp icmp type echo-reply icmp code 0 ip daddr . ip saddr . icmp id . icmp sequence @live4 counter accept
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request icmpv6 code 0 icmpv6 sequence >= 0 ip6 saddr . ip6 daddr @grant_in6 counter accept
    ip6 nexthdr ipv6-icmp icmpv6 type echo-reply icmpv6 code 0 ip6 daddr . ip6 saddr . icmpv6 id . icmpv6 sequence @live6 counter accept
    counter drop
  }
`
	if !strings.Contains(plan, wantEchoIn) {
		t.Fatal("echo_in must match the complete reversed live tuple or count a drop")
	}
	for _, clause := range []string{
		`iifname != "zhlab-wga" accept`,
		"meta nfproto ipv4 ip saddr @peer4 ip daddr @self4 jump echo_in",
		"meta nfproto ipv6 ip6 saddr @peer6 ip6 daddr @self6 jump echo_in",
	} {
		if !strings.Contains(plan, clause) {
			t.Fatalf("missing ingress binding: %s", clause)
		}
	}

	// Retain the authorized peer/grants: revoking permission would test a
	// different rejection path instead of stale reply state (P1-13 S4(c)).
	replace, err := filter.RenderReplaceSets("zhlab-stale", filterTestPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"4", "6"} {
		if !strings.Contains(replace, "flush set inet zhlab-stale live"+family+"\n") {
			t.Fatalf("barrier did not invalidate live%s", family)
		}
		for _, set := range []string{"peer", "grant_in", "grant_out"} {
			if !strings.Contains(replace, "add element inet zhlab-stale "+set+family+" {") {
				t.Fatalf("barrier failed to retain %s%s", set, family)
			}
		}
		if strings.Contains(replace, "add element inet zhlab-stale live"+family) {
			t.Fatalf("barrier restored stale live%s authority", family)
		}
	}
	if strings.Contains(replace, "gate_open") {
		t.Fatal("set replacement must not reopen the gate before verification")
	}
}

// AB-10/AB-11: readback must refuse a reply rule that bypasses live matching.
// The real nftables 1.1.6 fixture anchors this independently of plan rendering.
func TestAB10_AB11_FilterStaleEchoReadbackRefusesBypass(t *testing.T) {
	raw := filterFixtureBytes(t, "closed")
	if _, err := filter.ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg"); err != nil {
		t.Fatalf("valid baseline: %v", err)
	}
	for _, tc := range []struct {
		name string
		old  string
		new  string
	}{
		{"IPv4_visibility", `"right": "@live4"`, `"right": "@peer4"`},
		{"IPv6_visibility", `"right": "@live6"`, `"right": "@peer6"`},
		{"IPv4_grant", `"right": "@live4"`, `"right": "@grant_out4"`},
		{"IPv6_grant", `"right": "@live6"`, `"right": "@grant_out6"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := bytes.Replace(raw, []byte(tc.old), []byte(tc.new), 1)
			if bytes.Equal(raw, mutated) {
				t.Fatal("fixture mutation did not reach a live-tuple lookup")
			}
			if _, err := filter.ParseAndVerifyTableJSON(mutated, "zhlab-smoke", "zhlab-wg"); err == nil {
				t.Fatal("readback accepted stale-reply authorization bypass")
			}
		})
	}
}
