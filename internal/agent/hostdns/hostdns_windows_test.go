//go:build windows

package hostdns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type testWinEnv struct {
	root       registry.Key
	base       string
	policyBase string
	rulePath   string
	policyPath string
	notifies   int
	adapters   []adapterDNS
	adapterErr error
}

func newTestWinEnv(t *testing.T) (*testWinEnv, *Manager) {
	t.Helper()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	base := `Software\zedhub-test-` + hex.EncodeToString(raw[:])
	k, _, err := registry.CreateKey(registry.CURRENT_USER, base, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	_ = k.Close()
	t.Cleanup(func() {
		deleteRegTree(registry.CURRENT_USER, base)
	})
	env := &testWinEnv{
		root:       registry.CURRENT_USER,
		base:       base,
		policyBase: base + `\DnsPolicyConfig`,
		rulePath:   base + `\DnsPolicyConfig\` + nrptRuleID,
		policyPath: base + `\Policy`,
	}
	return env, env.newManager(ModeAuto)
}

func (e *testWinEnv) newManager(mode Mode) *Manager {
	m := New(Options{Mode: mode})
	m.root = e.root
	m.rulePath = e.rulePath
	m.policyPath = e.policyPath
	m.readAdapters = func() ([]adapterDNS, error) {
		return slices.Clone(e.adapters), e.adapterErr
	}
	m.notify = func() error {
		e.notifies++
		return nil
	}
	return m
}

func deleteRegTree(root registry.Key, path string) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	names, err := k.ReadSubKeyNames(0)
	_ = k.Close()
	if err == nil {
		for _, name := range names {
			deleteRegTree(root, path+`\`+name)
		}
	}
	_ = registry.DeleteKey(root, path)
}

func mustAddrPort(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func checkRuleValues(t *testing.T, root registry.Key, path, wantServer string, wantNames []string) {
	t.Helper()
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open rule key: %v", err)
	}
	defer func() { _ = k.Close() }()

	ki, err := k.Stat()
	if err != nil {
		t.Fatalf("stat rule key: %v", err)
	}
	if ki.SubKeyCount != 0 || ki.ValueCount != nrptValueCount {
		t.Fatalf("subkeys=%d values=%d, want 0 and %d", ki.SubKeyCount, ki.ValueCount, nrptValueCount)
	}
	ver, verType, err := k.GetIntegerValue(nrptValueVersion)
	if err != nil || verType != registry.DWORD || ver != nrptVersion {
		t.Fatalf("Version = (%d, %d, %v), want (2, DWORD)", ver, verType, err)
	}
	opts, optsType, err := k.GetIntegerValue(nrptValueConfigOptions)
	if err != nil || optsType != registry.DWORD || opts != nrptConfigOptions {
		t.Fatalf("ConfigOptions = (%d, %d, %v), want (8, DWORD)", opts, optsType, err)
	}
	srv, srvType, err := k.GetStringValue(nrptValueGenericDNSServers)
	if err != nil || srvType != registry.SZ || srv != wantServer {
		t.Fatalf("GenericDNSServers = (%q, %d, %v), want (%q, SZ)", srv, srvType, err, wantServer)
	}
	names, namesType, err := k.GetStringsValue(nrptValueName)
	if err != nil || namesType != registry.MULTI_SZ || !slices.Equal(names, wantNames) {
		t.Fatalf("Name = (%v, %d, %v), want (%v, MULTI_SZ)", names, namesType, err, wantNames)
	}
}

func ruleExists(t *testing.T, root registry.Key, path string) bool {
	t.Helper()
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if isKeyNotExist(err) {
		return false
	}
	if err != nil {
		t.Fatalf("open rule key: %v", err)
	}
	_ = k.Close()
	return true
}

func TestWindowsRuleContent(t *testing.T) {
	env, m := newTestWinEnv(t)
	ctx := context.Background()
	listen := mustAddrPort(t, "127.0.0.55:53")

	if err := m.Apply(ctx, Config{
		Interface: "zedhub0",
		Listen:    listen,
		Domains:   []string{"zedhub.internal", "corp.example", "."},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	checkRuleValues(t, env.root, env.rulePath, "127.0.0.55", []string{".", ".corp.example", ".zedhub.internal"})
	if env.notifies != 1 {
		t.Fatalf("notifies = %d, want 1", env.notifies)
	}

	// Same domains in another order keep stable ordering and do not notify.
	if err := m.Apply(ctx, Config{
		Interface: "zedhub0",
		Listen:    listen,
		Domains:   []string{".", "zedhub.internal", "corp.example"},
	}); err != nil {
		t.Fatalf("Apply reordered: %v", err)
	}
	checkRuleValues(t, env.root, env.rulePath, "127.0.0.55", []string{".", ".corp.example", ".zedhub.internal"})
	if env.notifies != 1 {
		t.Fatalf("notifies after reorder = %d, want 1", env.notifies)
	}

	// Updating to another domain list replaces the rule and notifies once.
	if err := m.Apply(ctx, Config{
		Interface: "zedhub0",
		Listen:    listen,
		Domains:   []string{"other.example"},
	}); err != nil {
		t.Fatalf("Apply update: %v", err)
	}
	checkRuleValues(t, env.root, env.rulePath, "127.0.0.55", []string{".other.example"})
	if env.notifies != 2 {
		t.Fatalf("notifies after update = %d, want 2", env.notifies)
	}

	// Exactly 50 domains succeeds; 51 returns ErrUnavailable without changing the rule.
	domains50 := make([]string, maxNRPTDomains)
	want50 := make([]string, maxNRPTDomains)
	for i := range maxNRPTDomains {
		d := fmt.Sprintf("d%02d.example", i)
		domains50[i] = d
		want50[i] = "." + d
	}
	if err := m.Apply(ctx, Config{Interface: "zedhub0", Listen: listen, Domains: domains50}); err != nil {
		t.Fatalf("Apply 50 domains: %v", err)
	}
	checkRuleValues(t, env.root, env.rulePath, "127.0.0.55", want50)

	domains51 := append(slices.Clone(domains50), "d50.example")
	if err := m.Apply(ctx, Config{Interface: "zedhub0", Listen: listen, Domains: domains51}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Apply 51 domains = %v, want ErrUnavailable", err)
	}
	checkRuleValues(t, env.root, env.rulePath, "127.0.0.55", want50)
}

func TestWindowsApplyIsIdempotent(t *testing.T) {
	env, m := newTestWinEnv(t)
	ctx := context.Background()
	cfg := Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal", "corp.example"},
	}

	if err := m.Apply(ctx, cfg); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if env.notifies != 1 {
		t.Fatalf("notifies after first Apply = %d, want 1", env.notifies)
	}
	if err := m.Apply(ctx, cfg); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if env.notifies != 1 {
		t.Fatalf("notifies after second Apply = %d, want 1", env.notifies)
	}
	checkRuleValues(t, env.root, env.rulePath, "127.0.0.55", []string{".corp.example", ".zedhub.internal"})
}

func TestAB17_WindowsRestoreAfterCrash(t *testing.T) {
	env, m1 := newTestWinEnv(t)
	ctx := context.Background()
	if err := m1.Apply(ctx, Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	foreignPath := env.policyBase + `\{00000000-0000-0000-0000-000000000001}`
	fk, _, err := registry.CreateKey(env.root, foreignPath, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if err := fk.SetStringValue("GenericDNSServers", "192.0.2.53"); err != nil {
		_ = fk.Close()
		t.Fatal(err)
	}
	_ = fk.Close()

	// Fresh manager simulates restart after a crash without a state file.
	m2 := env.newManager(ModeAuto)
	if err := m2.Restore(ctx); err != nil {
		t.Fatalf("Restore after crash: %v", err)
	}
	if ruleExists(t, env.root, env.rulePath) {
		t.Fatal("agent rule still exists after Restore")
	}
	if env.notifies != 2 {
		t.Fatalf("notifies after Restore = %d, want 2", env.notifies)
	}

	// Foreign sibling rule must remain untouched.
	fk, err = registry.OpenKey(env.root, foreignPath, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("foreign rule missing after Restore: %v", err)
	}
	val, _, err := fk.GetStringValue("GenericDNSServers")
	_ = fk.Close()
	if err != nil || val != "192.0.2.53" {
		t.Fatalf("foreign rule changed: (%q, %v)", val, err)
	}

	// Restoring again with no key is a no-op and must not signal.
	if err := m2.Restore(ctx); err != nil {
		t.Fatalf("second Restore: %v", err)
	}
	if env.notifies != 2 {
		t.Fatalf("notifies after second Restore = %d, want 2", env.notifies)
	}
}

func TestAB17_WindowsOrganizationPolicyWins(t *testing.T) {
	env, m := newTestWinEnv(t)
	ctx := context.Background()
	cfg := Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}

	// An empty policy container has no rules, so local rules still apply.
	pk, _, err := registry.CreateKey(env.root, env.policyPath, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	_ = pk.Close()
	if err := m.Apply(ctx, cfg); err != nil {
		t.Fatalf("Apply with empty policy key: %v", err)
	}
	if err := m.Restore(ctx); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	notifiesBefore := env.notifies

	// Once a subkey exists, organization policy owns the table.
	orgRule, _, err := registry.CreateKey(env.root, env.policyPath+`\{11111111-1111-1111-1111-111111111111}`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	_ = orgRule.Close()

	if err := m.Apply(ctx, cfg); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Apply with org policy = %v, want ErrUnavailable", err)
	}
	if ruleExists(t, env.root, env.rulePath) {
		t.Fatal("agent rule created while org policy is active")
	}
	if env.notifies != notifiesBefore {
		t.Fatalf("notifies changed with org policy: got %d, want %d", env.notifies, notifiesBefore)
	}
}

func TestWindowsUnsupportedModesAndPort(t *testing.T) {
	ctx := context.Background()
	valid := Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}
	for _, mode := range []Mode{ModeNone, ModeResolved, ModeFile, Mode("invalid")} {
		env, _ := newTestWinEnv(t)
		m := env.newManager(mode)
		if err := m.Apply(ctx, valid); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("mode %q Apply = %v, want ErrUnavailable", mode, err)
		}
		if ruleExists(t, env.root, env.rulePath) || env.notifies != 0 {
			t.Fatalf("mode %q changed host or notified", mode)
		}
	}

	for _, mode := range []Mode{"", ModeAuto} {
		env, _ := newTestWinEnv(t)
		m := env.newManager(mode)
		cfg := valid
		cfg.Listen = mustAddrPort(t, "127.0.0.55:5353")
		if err := m.Apply(ctx, cfg); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("mode %q non-53 Apply = %v, want ErrUnavailable", mode, err)
		}
		if ruleExists(t, env.root, env.rulePath) || env.notifies != 0 {
			t.Fatalf("mode %q non-53 changed host or notified", mode)
		}
	}

	env, m := newTestWinEnv(t)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.Apply(canceled, valid); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Apply = %v, want context.Canceled", err)
	}
	if ruleExists(t, env.root, env.rulePath) || env.notifies != 0 {
		t.Fatal("canceled Apply changed host or notified")
	}
}

func TestWindowsWriteFailureLeavesNoRule(t *testing.T) {
	ctx := context.Background()
	cfg := Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}

	t.Run("closed_root", func(t *testing.T) {
		env, m := newTestWinEnv(t)
		closed, _, err := registry.CreateKey(registry.CURRENT_USER, env.base+`\closed`, registry.ALL_ACCESS)
		if err != nil {
			t.Fatal(err)
		}
		_ = closed.Close()
		m.root = closed
		m.rulePath = `DnsPolicyConfig\` + nrptRuleID
		m.policyPath = `Policy`
		if err := m.Apply(ctx, cfg); err == nil {
			t.Fatal("expected error with closed root")
		}
		if ruleExists(t, env.root, env.base+`\closed\`+m.rulePath) || env.notifies != 0 {
			t.Fatal("closed root left rule or notified")
		}
	})

	t.Run("read_only_parent", func(t *testing.T) {
		env, m := newTestWinEnv(t)
		parent := env.base + `\ReadOnly`
		k, _, err := registry.CreateKey(registry.CURRENT_USER, parent, registry.READ)
		if err != nil {
			t.Fatal(err)
		}
		_ = k.Close()
		// Windows checks the key's own ACL when it creates a subkey, not the
		// access of the handle that was used to reach it.
		setKeyACL(t, parent, "D:P(A;;KR;;;WD)")
		t.Cleanup(func() { setKeyACL(t, parent, "D:P(A;;KA;;;WD)") })
		m.root = registry.CURRENT_USER
		m.rulePath = parent + `\` + nrptRuleID
		if err := m.Apply(ctx, cfg); !errors.Is(err, errWriteFailed) {
			t.Fatalf("read-only parent Apply = %v, want errWriteFailed", err)
		}
		if ruleExists(t, registry.CURRENT_USER, m.rulePath) || env.notifies != 0 {
			t.Fatal("read-only parent left rule or notified")
		}
	})
}

func setKeyACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(`CURRENT_USER\`+path, windows.SE_REGISTRY_KEY,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRefreshSeesExternalEdit(t *testing.T) {
	env, m := newTestWinEnv(t)
	env.adapters = []adapterDNS{{
		name:       "Ethernet",
		ifIndex:    7,
		ipv4Metric: 10,
		operUp:     true,
		servers:    []netip.Addr{mustAddr(t, "192.0.2.1")},
	}}
	if err := m.Apply(context.Background(), Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := m.Refresh(); err != nil {
		t.Fatalf("Refresh unchanged: %v", err)
	}

	// Update adapters before external edit; Refresh must still update Previous.
	env.adapters[0].servers = []netip.Addr{mustAddr(t, "198.51.100.1")}
	if got := m.Upstreams(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "198.51.100.1:53")}) {
		t.Fatalf("Upstreams() = %v", got)
	}
	if got := m.Previous(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "192.0.2.1:53")}) {
		t.Fatalf("Previous() changed before Refresh: %v", got)
	}

	k, err := registry.OpenKey(env.root, env.rulePath, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringsValue(nrptValueName, []string{".tampered.example"}); err != nil {
		_ = k.Close()
		t.Fatal(err)
	}
	_ = k.Close()
	if err := m.Refresh(); !errors.Is(err, ErrModified) {
		t.Fatalf("Refresh after edit = %v, want ErrModified", err)
	}
	if got := m.Previous(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "198.51.100.1:53")}) {
		t.Fatalf("Previous() after Refresh = %v", got)
	}

	// Restore expected content, then delete the key.
	k, err = registry.OpenKey(env.root, env.rulePath, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringsValue(nrptValueName, []string{".zedhub.internal"}); err != nil {
		_ = k.Close()
		t.Fatal(err)
	}
	_ = k.Close()
	if err := m.Refresh(); err != nil {
		t.Fatalf("Refresh after repair: %v", err)
	}

	if err := registry.DeleteKey(env.root, env.rulePath); err != nil {
		t.Fatal(err)
	}
	if err := m.Refresh(); !errors.Is(err, ErrModified) {
		t.Fatalf("Refresh after delete = %v, want ErrModified", err)
	}
}

func TestWindowsPreviousResolvers(t *testing.T) {
	tests := []struct {
		name     string
		overlay  string
		own      netip.AddrPort
		adapters []adapterDNS
		want     []netip.AddrPort
	}{
		{
			name:    "filters_special_and_overlay",
			overlay: "zedhub0",
			own:     mustAddrPort(t, "127.0.0.55:53"),
			adapters: []adapterDNS{
				{
					name:       "down",
					ifIndex:    2,
					ipv4Metric: 1,
					operUp:     false,
					servers:    []netip.Addr{mustAddr(t, "192.0.2.2")},
				},
				{
					name:       "loopback",
					ifIndex:    1,
					ipv4Metric: 1,
					operUp:     true,
					loopback:   true,
					servers:    []netip.Addr{mustAddr(t, "192.0.2.3")},
				},
				{
					name:       "Zedhub0",
					ifIndex:    9,
					ipv4Metric: 1,
					operUp:     true,
					servers:    []netip.Addr{mustAddr(t, "192.0.2.4")},
				},
				{
					name:       "Ethernet",
					ifIndex:    12,
					ipv4Metric: 10,
					ipv6Metric: 20,
					operUp:     true,
					servers: []netip.Addr{
						mustAddr(t, "0.0.0.0"),
						mustAddr(t, "::"),
						mustAddr(t, "224.0.0.1"),
						mustAddr(t, "ff02::1"),
						mustAddr(t, "127.0.0.55"),
						mustAddr(t, "::1"),
						mustAddr(t, "fec0:0:0:ffff::1"),
						mustAddr(t, "fec0::2"),
						mustAddr(t, "1.1.1.1"),
						mustAddr(t, "fe80::1"),
					},
				},
			},
			want: []netip.AddrPort{
				mustAddrPort(t, "1.1.1.1:53"),
				mustAddrPort(t, "[fe80::1%12]:53"),
			},
		},
		{
			name:    "metric_by_family_dedup_and_limit",
			overlay: "zedhub0",
			own:     mustAddrPort(t, "127.0.0.55:53"),
			adapters: []adapterDNS{
				{
					name:       "slow-v4-fast-v6",
					ifIndex:    4,
					ipv4Metric: 50,
					ipv6Metric: 5,
					operUp:     true,
					servers: []netip.Addr{
						mustAddr(t, "192.0.2.9"),
						mustAddr(t, "2001:db8::1"),
					},
				},
				{
					name:       "fast-v4-slow-v6",
					ifIndex:    5,
					ipv4Metric: 10,
					ipv6Metric: 60,
					operUp:     true,
					servers: []netip.Addr{
						mustAddr(t, "192.0.2.9"),
						mustAddr(t, "192.0.2.1"),
						mustAddr(t, "192.0.2.2"),
						mustAddr(t, "192.0.2.3"),
						mustAddr(t, "192.0.2.4"),
						mustAddr(t, "192.0.2.5"),
						mustAddr(t, "192.0.2.6"),
						mustAddr(t, "192.0.2.7"),
						mustAddr(t, "2001:db8::2"),
					},
				},
			},
			want: []netip.AddrPort{
				mustAddrPort(t, "[2001:db8::1]:53"),
				mustAddrPort(t, "192.0.2.9:53"),
				mustAddrPort(t, "192.0.2.1:53"),
				mustAddrPort(t, "192.0.2.2:53"),
				mustAddrPort(t, "192.0.2.3:53"),
				mustAddrPort(t, "192.0.2.4:53"),
				mustAddrPort(t, "192.0.2.5:53"),
				mustAddrPort(t, "192.0.2.6:53"),
			},
		},
		{
			name:    "skips_link_local_without_ifindex",
			overlay: "zedhub0",
			own:     mustAddrPort(t, "127.0.0.55:53"),
			adapters: []adapterDNS{{
				name:       "Ethernet",
				ifIndex:    0,
				ipv6Metric: 1,
				operUp:     true,
				servers:    []netip.Addr{mustAddr(t, "fe80::1")},
			}},
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := filterResolvers(tc.adapters, tc.overlay, tc.own)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("filterResolvers() = %v, want %v", got, tc.want)
			}
		})
	}

	// Previous returns a defensive copy.
	env, m := newTestWinEnv(t)
	env.adapters = []adapterDNS{{
		name:       "Ethernet",
		ifIndex:    3,
		ipv4Metric: 10,
		operUp:     true,
		servers:    []netip.Addr{mustAddr(t, "192.0.2.10")},
	}}
	if err := m.Apply(context.Background(), Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}); err != nil {
		t.Fatal(err)
	}
	prev := m.Previous()
	prev[0] = mustAddrPort(t, "198.51.100.99:53")
	if got := m.Previous(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "192.0.2.10:53")}) {
		t.Fatalf("Previous() was mutated: %v", got)
	}
}

func TestAB21_WindowsHostDNSErrorsAreFixed(t *testing.T) {
	canaries := []string{
		"secret-domain.example",
		"198.51.100.77",
		"canaryif",
		"CANARY_REG_KEY",
	}
	checkNoCanary := func(t *testing.T, label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error", label)
		}
		msg := err.Error()
		for _, c := range canaries {
			if strings.Contains(msg, c) {
				t.Fatalf("%s: error leaked canary %q: %q", label, c, msg)
			}
		}
	}

	env, m := newTestWinEnv(t)
	ctx := context.Background()
	checkNoCanary(t, "bad_domain", m.Apply(ctx, Config{
		Interface: "canaryif",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"~secret-domain.example"},
	}))
	checkNoCanary(t, "non_loopback", m.Apply(ctx, Config{
		Interface: "canaryif",
		Listen:    mustAddrPort(t, "198.51.100.77:53"),
		Domains:   []string{"secret-domain.example"},
	}))
	checkNoCanary(t, "non_53", m.Apply(ctx, Config{
		Interface: "canaryif",
		Listen:    mustAddrPort(t, "127.0.0.55:5353"),
		Domains:   []string{"secret-domain.example"},
	}))

	// Closed root must fail with a fixed error containing no canary key name.
	closed, _, err := registry.CreateKey(registry.CURRENT_USER, env.base+`\CANARY_REG_KEY`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	m.root = closed
	m.rulePath = `CANARY_REG_KEY\secret-domain.example`
	m.policyPath = `CANARY_REG_KEY\policy`
	checkNoCanary(t, "closed_apply", m.Apply(ctx, Config{
		Interface: "canaryif",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"secret-domain.example"},
	}))
	checkNoCanary(t, "closed_restore", m.Restore(ctx))
}
