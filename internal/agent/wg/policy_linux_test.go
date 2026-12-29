//go:build linux

package wg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/bypass"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestRuleRoundTrip(t *testing.T) {
	for _, want := range []rule{
		{priority: bypassPriority, mark: bypass.Mark, table: unix.RT_TABLE_MAIN},
		{v6: true, priority: exitTable, table: exitTable},
		{v6: true, priority: lanDNSPriority, table: exitTable, protocol: unix.IPPROTO_UDP, dport: 53},
	} {
		got, own, err := parseRule(want.marshal())
		if err != nil || !own || got != want {
			t.Errorf("got %+v own=%v err=%v, want %+v", got, own, err, want)
		}
	}
	foreign := appendUint32Attr(make([]byte, fibRuleHdrLen), unix.FRA_PRIORITY, exitTable)
	foreign[0] = unix.AF_INET
	if _, own, err := parseRule(foreign); own || err != nil {
		t.Errorf("rule of another program: own=%v err=%v", own, err)
	}
	if _, _, err := parseRule(make([]byte, fibRuleHdrLen-1)); err == nil {
		t.Error("truncated rule accepted")
	}
}

func FuzzParseRuleAndRoute(f *testing.F) {
	f.Add(rule{priority: exitTable, table: exitTable}.marshal())
	f.Fuzz(func(_ *testing.T, raw []byte) {
		_, _, _ = parseRule(raw)
		_, _, _ = parseRoute(raw)
	})
}

const policyChildEnv = "ZEDHUB_WG_POLICY_CHILD"

// TestAB10_AB19_ExitRouting asks the kernel where packets go while an exit is
// selected: before there is a device, with it, and after it is gone (ADR-216).
func TestAB10_AB19_ExitRouting(t *testing.T) {
	if os.Getenv("ZEDHUB_TEST_WG_PACKETS") != "1" {
		t.Skip("set ZEDHUB_TEST_WG_PACKETS=1 for root-only namespace tests")
	}
	if os.Geteuid() != 0 {
		t.Fatal("explicit routing test requires root")
	}
	if ns := os.Getenv(policyChildEnv); ns != "" {
		if got := strings.TrimSpace(policyCommand(t, "ip", "netns", "identify")); got != ns || !strings.HasPrefix(ns, "zhlab-") {
			t.Fatal("refusing to change routes outside the expected namespace")
		}
		exitRoutingCases(t)
		return
	}
	ns := fmt.Sprintf("zhlab-wgx-%d", os.Getpid())
	policyCommand(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { policyCommand(t, "ip", "netns", "del", ns) })
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	// #nosec G204 -- test-only self re-execution inside an owned zhlab- namespace.
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns, executable, "-test.run=^TestAB10_AB19_ExitRouting$", "-test.v", "-test.timeout=35s")
	cmd.Env = append(os.Environ(), policyChildEnv+"="+ns)
	out, err := cmd.CombinedOutput()
	t.Logf("routing cases:\n%s", out)
	if err != nil {
		t.Fatal(err)
	}
}

func policyCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- fixed test commands.
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out)
}

// routeDevice returns the interface for a destination, or "blocked".
func routeDevice(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// #nosec G204 -- fixed test commands.
	out, err := exec.CommandContext(ctx, "ip", append([]string{"route", "get"}, args...)...).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "RTNETLINK answers") {
			return "blocked"
		}
		t.Fatalf("route get %v: %v: %s", args, err, out)
	}
	fields := strings.Fields(string(out))
	for i, f := range fields[:len(fields)-1] {
		if f == "dev" {
			if fields[i+1] == "lo" {
				return "blocked"
			}
			return fields[i+1]
		}
	}
	t.Fatalf("route get %v: %s", args, out)
	return ""
}

func exitRoutingCases(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const lan, tunnel = "zhlab-lan", "zhlab-xwg"
	policyCommand(t, "ip", "link", "set", "lo", "up")
	policyCommand(t, "ip", "link", "add", lan, "type", "dummy")
	policyCommand(t, "ip", "link", "set", lan, "up")
	policyCommand(t, "ip", "addr", "add", "198.51.100.5/24", "dev", lan)
	policyCommand(t, "ip", "addr", "add", "2001:db8:51::5/64", "dev", lan, "nodad")
	policyCommand(t, "ip", "route", "add", "default", "via", "198.51.100.1")
	policyCommand(t, "ip", "-6", "route", "add", "default", "via", "2001:db8:51::1")

	m, err := NewManager(ManagerConfig{InterfaceName: tunnel, Backend: BackendUserspace})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	check := func(step string, want map[string]string) {
		t.Helper()
		for query, dev := range want {
			if got := routeDevice(t, strings.Fields(query)...); got != dev {
				t.Errorf("%s: %s goes to %s, want %s", step, query, got, dev)
			}
		}
	}
	set := func(exit ExitRouting) {
		t.Helper()
		if err := m.SetExit(ctx, exit); err != nil {
			t.Fatal(err)
		}
	}
	const web4, web6, host4, host6 = "203.0.113.9", "2001:db8:113::9", "198.51.100.7", "2001:db8:51::7"
	marked := fmt.Sprintf(" mark %#x", bypass.Mark)
	dns := " ipproto udp dport 53"

	set(ExitRouting{})
	if out := policyCommand(t, "ip", "rule") + policyCommand(t, "ip", "-6", "rule"); strings.Contains(out, "5200") {
		t.Fatalf("rules without a choice:\n%s", out)
	}
	check("no exit", map[string]string{web4: lan, web6: lan, host4: lan})

	blocked := map[string]string{web4: "blocked", web6: "blocked", host4: "blocked", host6: "blocked", web4 + marked: lan, web6 + marked: lan}
	set(ExitRouting{Selected: true})
	check("no device", blocked)
	set(ExitRouting{Selected: true, AllowLAN: true})
	check("LAN allowed", map[string]string{web4: "blocked", web6: "blocked", host4: lan, host6: lan,
		host4 + dns: "blocked", host6 + dns: "blocked", host4 + " ipproto tcp dport 53": "blocked", host4 + " ipproto tcp dport 443": lan})
	set(ExitRouting{Selected: true})
	check("LAN refused again", blocked)

	raw, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewPrivateKey([KeySize]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	spec := DeviceSpec{PrivateKey: key, PublicKey: [KeySize]byte(raw.PublicKey()), MTU: TunnelMTU,
		SelfAddresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00:db8::1/128")},
		Peers: []admission.WireGuardPeer{{NodeID: "exit", PublicKey: [KeySize]byte{1},
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd00:db8::2/128")},
			ExitRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}}}
	if err := errors.Join(m.EnsureDevice(ctx, false), m.Apply(ctx, spec), m.Verify(ctx, spec)); err != nil {
		t.Fatal(err)
	}
	through := map[string]string{web4: tunnel, web6: tunnel, host4: tunnel, "100.64.0.2": tunnel, "fd00:db8::2": tunnel, web4 + marked: lan, web6 + marked: lan}
	check("tunnel", through)

	// Somebody removes a rule: the next check reports it and puts it back.
	policyCommand(t, "ip", "rule", "del", "priority", "5200")
	if err := m.Verify(ctx, spec); !errors.Is(err, ErrVerificationMismatch) {
		t.Errorf("verify without the exit rule: %v", err)
	}
	if err := errors.Join(m.RefreshRoutes(ctx), m.Verify(ctx, spec)); err != nil {
		t.Fatal(err)
	}
	check("repaired", through)

	// A new network of the host is part of the LAN only if the user allows it.
	policyCommand(t, "ip", "addr", "add", "192.0.2.5/24", "dev", lan)
	set(ExitRouting{Selected: true, AllowLAN: true})
	check("new network", map[string]string{"192.0.2.9": lan, web4: tunnel})
	policyCommand(t, "ip", "addr", "del", "192.0.2.5/24", "dev", lan)
	if err := m.RefreshRoutes(ctx); err != nil {
		t.Fatal(err)
	}
	check("network gone", map[string]string{"192.0.2.9": tunnel, host4: lan})
	set(ExitRouting{Selected: true})

	if err := m.Isolate(ctx); err != nil {
		t.Fatal(err)
	}
	check("isolated", blocked)
	if err := m.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	check("device gone", blocked)

	set(ExitRouting{})
	check("cleared", map[string]string{web4: lan, web6: lan, host4: lan, host6: lan})
	left := policyCommand(t, "ip", "rule") + policyCommand(t, "ip", "-6", "rule") +
		policyCommand(t, "ip", "route", "show", "table", "all", "proto", "99") + policyCommand(t, "ip", "-6", "route", "show", "table", "all", "proto", "99")
	if strings.Contains(left, "5200") || strings.Contains(left, "5180") || strings.Contains(left, "5195") {
		t.Errorf("left over:\n%s", left)
	}
}
