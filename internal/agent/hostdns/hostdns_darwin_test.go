//go:build darwin

package hostdns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/resolverfiles"
)

type fakeZoneStore struct {
	applyZones   []string
	applyErr     error
	restoreCalls int
	restoreErr   error
	intact       bool
	intactErr    error
	intactZones  []string
}

func (f *fakeZoneStore) Apply(zones []string) error {
	f.applyZones = slices.Clone(zones)
	return f.applyErr
}

func (f *fakeZoneStore) Restore() (bool, error) {
	f.restoreCalls++
	return f.restoreErr == nil, f.restoreErr
}

func (f *fakeZoneStore) Intact(zones []string) (bool, error) {
	f.intactZones = slices.Clone(zones)
	return f.intact, f.intactErr
}

func mustAddrPort(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

func TestDarwinApplyValidation(t *testing.T) {
	tooMany := make([]string, resolverfiles.MaxZones+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("z%02d.example", i)
	}
	tests := []struct {
		name    string
		mode    Mode
		listen  string
		domains []string
		wantErr error
	}{
		{"mode_none", ModeNone, "127.0.0.1:5553", []string{"zedhub.internal"}, ErrUnavailable},
		{"mode_resolved", ModeResolved, "127.0.0.1:5553", []string{"zedhub.internal"}, ErrUnavailable},
		{"mode_file", ModeFile, "127.0.0.1:5553", []string{"zedhub.internal"}, ErrUnavailable},
		{"mode_invalid", Mode("other"), "127.0.0.1:5553", []string{"zedhub.internal"}, ErrUnavailable},
		{"wrong_port", ModeAuto, "127.0.0.1:53", []string{"zedhub.internal"}, ErrUnavailable},
		{"wrong_addr", "", "127.0.0.55:5553", []string{"zedhub.internal"}, ErrUnavailable},
		{"ipv6_loopback", ModeAuto, "[::1]:5553", []string{"zedhub.internal"}, ErrUnavailable},
		{"catch_all_only", ModeAuto, "127.0.0.1:5553", []string{"."}, ErrUnavailable},
		{"catch_all_mixed", ModeAuto, "127.0.0.1:5553", []string{"zedhub.internal", "."}, ErrUnavailable},
		{"too_many_zones", ModeAuto, "127.0.0.1:5553", tooMany, ErrUnavailable},
		{"empty_domains", ModeAuto, "127.0.0.1:5553", nil, ErrUnavailable},
		{"bad_domain", ModeAuto, "127.0.0.1:5553", []string{"~zedhub.internal"}, errInvalidConfig},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeZoneStore{intact: true}
			m := New(Options{Mode: tc.mode})
			m.store = store
			err := m.Apply(context.Background(), Config{
				Interface: "utun3",
				Listen:    mustAddrPort(t, tc.listen),
				Domains:   tc.domains,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Apply = %v, want %v", err, tc.wantErr)
			}
			if store.applyZones != nil {
				t.Fatalf("store.Apply called with %v", store.applyZones)
			}
		})
	}
}

func TestDarwinParseResolvers(t *testing.T) {
	input := strings.Join([]string{
		"# comment",
		"; semicolon",
		"",
		"search example.com",
		"nameserver 1.1.1.1 # inline",
		"nameserver 127.0.0.1",
		"nameserver 127.0.0.55",
		"nameserver ::1",
		"nameserver 0.0.0.0",
		"nameserver ::",
		"nameserver 224.0.0.1",
		"nameserver ff02::1",
		"nameserver ::ffff:192.0.2.1",
		"nameserver fe80::1",
		"nameserver fe80::1%en0",
		"nameserver 2001:db8::1%en0",
		"nameserver 1.1.1.1",
		"nameserver not-an-ip",
		"nameserver 8.8.8.8 extra",
		"nameserver 2001:db8::1\r",
		"nameserver 8.8.8.8",
		"nameserver 8.8.4.4",
		"nameserver 9.9.9.9",
		"nameserver 4.2.2.1",
		"nameserver 4.2.2.2",
		"nameserver 4.2.2.3",
	}, "\n")

	got := parseResolvers([]byte(input))
	want := []netip.AddrPort{
		mustAddrPort(t, "1.1.1.1:53"),
		mustAddrPort(t, "[fe80::1%en0]:53"),
		mustAddrPort(t, "[2001:db8::1]:53"),
		mustAddrPort(t, "8.8.8.8:53"),
		mustAddrPort(t, "8.8.4.4:53"),
		mustAddrPort(t, "9.9.9.9:53"),
		mustAddrPort(t, "4.2.2.1:53"),
		mustAddrPort(t, "4.2.2.2:53"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parseResolvers:\ngot  %v\nwant %v", got, want)
	}
	if got := parseResolvers(nil); got != nil {
		t.Fatalf("parseResolvers(nil) = %v, want nil", got)
	}
}

func TestDarwinApplyRefreshRestore(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real-resolv.conf")
	resolvLink := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(target, []byte("nameserver 192.0.2.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, resolvLink); err != nil {
		t.Fatal(err)
	}

	store := &fakeZoneStore{intact: true}
	m := New(Options{Mode: ""})
	m.store = store
	m.resolvPath = resolvLink

	// Upstreams follows the symlink before Apply.
	if got := m.Upstreams(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "192.0.2.53:53")}) {
		t.Fatalf("Upstreams before Apply = %v", got)
	}

	cfg := Config{
		Interface: "utun3",
		Listen:    mustAddrPort(t, "127.0.0.1:5553"),
		Domains:   []string{"zedhub.internal", "corp.example", "zedhub.internal"},
	}
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !slices.Equal(store.applyZones, []string{"corp.example", "zedhub.internal"}) {
		t.Fatalf("applied zones = %v", store.applyZones)
	}
	if got := m.Previous(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "192.0.2.53:53")}) {
		t.Fatalf("Previous after Apply = %v", got)
	}

	// Update resolv.conf and simulate external edit to a zone file.
	if err := os.WriteFile(target, []byte("nameserver 198.51.100.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store.intact = false
	if err := m.Refresh(); !errors.Is(err, ErrModified) {
		t.Fatalf("Refresh after edit = %v, want ErrModified", err)
	}
	if got := m.Previous(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "198.51.100.53:53")}) {
		t.Fatalf("Previous after Refresh = %v", got)
	}

	store.restoreErr = resolverfiles.ErrModified
	if err := m.Restore(context.Background()); !errors.Is(err, ErrModified) {
		t.Fatalf("Restore = %v, want ErrModified", err)
	}
	if store.restoreCalls != 1 {
		t.Fatalf("restoreCalls = %d, want 1", store.restoreCalls)
	}

	// Restore works without a prior Apply.
	m2 := New(Options{Mode: ModeAuto})
	store2 := &fakeZoneStore{}
	m2.store = store2
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatalf("Restore without Apply: %v", err)
	}
	if store2.restoreCalls != 1 {
		t.Fatalf("restoreCalls without Apply = %d, want 1", store2.restoreCalls)
	}

	// Conflict from store maps to ErrUnavailable without marking active.
	m3 := New(Options{Mode: ModeAuto})
	store3 := &fakeZoneStore{applyErr: resolverfiles.ErrConflict}
	m3.store = store3
	if err := m3.Apply(context.Background(), cfg); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Apply conflict = %v, want ErrUnavailable", err)
	}
	if m3.active {
		t.Fatal("manager marked active after conflict")
	}

	// Missing and oversized resolv.conf are handled cleanly.
	m4 := New(Options{Mode: ModeAuto})
	m4.resolvPath = filepath.Join(dir, "missing")
	if got := m4.Upstreams(); got != nil {
		t.Fatalf("Upstreams missing = %v, want nil", got)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), maxResolvConfBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	m4.resolvPath = big
	if err := m4.Refresh(); !errors.Is(err, errReadFailed) {
		t.Fatalf("Refresh oversized = %v, want errReadFailed", err)
	}
}
