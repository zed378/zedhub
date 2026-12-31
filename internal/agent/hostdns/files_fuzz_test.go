//go:build linux || windows || darwin

package hostdns

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func FuzzParsePreviousResolvers(f *testing.F) {
	f.Add([]byte("nameserver 1.1.1.1\nnameserver 127.0.0.55\nnameserver 8.8.8.8\n"), "127.0.0.55:53")
	f.Add([]byte("# comment\n; semi\nnameserver 2001:db8::1\r\nnameserver 2001:db8::1\n"), "127.0.0.55:53")
	f.Add([]byte("nameserver 0.0.0.0\nnameserver ::\nnameserver 224.0.0.1\nnameserver ::ffff:192.0.2.1\nnameserver fe80::1%eth0\n"), "127.0.0.55:53")
	f.Add([]byte(strings.Repeat("nameserver 1.1.1.1\n", 12)), "")
	f.Add([]byte("nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\nnameserver 192.0.2.4\nnameserver 192.0.2.5\nnameserver 192.0.2.6\nnameserver 192.0.2.7\nnameserver 192.0.2.8\nnameserver 192.0.2.9\n"), "127.0.0.55:53")
	f.Add([]byte(""), "")

	f.Fuzz(func(t *testing.T, data []byte, ownStr string) {
		if len(data) > maxOriginalBytes {
			return
		}
		own, _ := netip.ParseAddrPort(ownStr)
		var ownNorm netip.AddrPort
		hasOwn := own.IsValid()
		if hasOwn {
			ownNorm = netip.AddrPortFrom(own.Addr().Unmap(), own.Port())
		}

		got := parsePreviousResolvers(data, own)
		if len(got) > maxPreviousResolvers {
			t.Fatalf("returned %d resolvers, max %d", len(got), maxPreviousResolvers)
		}
		seen := make(map[netip.AddrPort]struct{}, len(got))
		var rendered strings.Builder
		for _, ap := range got {
			if !ap.IsValid() || ap.Port() != 53 {
				t.Fatalf("invalid addrport returned: %v", ap)
			}
			addr := ap.Addr()
			if addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
				t.Fatalf("disallowed resolver address returned: %v", ap)
			}
			if hasOwn && ap == ownNorm {
				t.Fatalf("own listener returned: %v", ap)
			}
			if _, dup := seen[ap]; dup {
				t.Fatalf("duplicate resolver returned: %v", ap)
			}
			seen[ap] = struct{}{}
			rendered.WriteString("nameserver ")
			rendered.WriteString(addr.String())
			rendered.WriteByte('\n')
		}
		reparsed := parsePreviousResolvers([]byte(rendered.String()), own)
		if !slices.Equal(got, reparsed) {
			t.Fatalf("round trip mismatch: %v != %v", got, reparsed)
		}
	})
}

func FuzzRenderResolvConf(f *testing.F) {
	f.Add([]byte("nameserver 1.1.1.1\nsearch corp.example lan.example\noptions ndots:2 timeout:3 attempts:2 edns0 trust-ad rotate\n"))
	f.Add([]byte("domain example.org\noptions ndots:0 timeout:1 attempts:1\n"))
	f.Add([]byte("options ndots:99 timeout:0 attempts:9 badopt\nsearch bad!token\n"))
	f.Add([]byte("# comment\r\nnameserver 127.0.0.55\r\n"))
	f.Add([]byte(""))

	listen := netip.MustParseAddr("127.0.0.55")
	own := netip.AddrPortFrom(listen, 53)
	prefix := managedMarker + "\nnameserver " + listen.String() + "\n"

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxOriginalBytes {
			return
		}
		out := renderResolvConf(data, listen)
		text := string(out)
		if !hasManagedMarker(out) {
			t.Fatalf("missing managed marker in %q", text)
		}
		if !strings.HasPrefix(text, prefix) {
			t.Fatalf("unexpected header in %q", text)
		}
		if !strings.HasSuffix(text, "\n") {
			t.Fatalf("output missing trailing newline: %q", text)
		}
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			switch fields[0] {
			case "search", "domain":
				for _, tok := range fields[1:] {
					if !validSearchToken(tok) {
						t.Fatalf("invalid search token emitted: %q", tok)
					}
				}
			case "options":
				for _, tok := range fields[1:] {
					switch {
					case tok == "edns0":
					case tok == "trust-ad":
						t.Fatalf("trust-ad leaked into options line: %q", line)
					case strings.HasPrefix(tok, "ndots:"):
						if n, err := strconv.Atoi(strings.TrimPrefix(tok, "ndots:")); err != nil || n < 0 || n > 15 {
							t.Fatalf("invalid ndots emitted: %q", tok)
						}
					case strings.HasPrefix(tok, "timeout:"):
						if n, err := strconv.Atoi(strings.TrimPrefix(tok, "timeout:")); err != nil || n < 1 || n > 30 {
							t.Fatalf("invalid timeout emitted: %q", tok)
						}
					case strings.HasPrefix(tok, "attempts:"):
						if n, err := strconv.Atoi(strings.TrimPrefix(tok, "attempts:")); err != nil || n < 1 || n > 5 {
							t.Fatalf("invalid attempts emitted: %q", tok)
						}
					default:
						t.Fatalf("unexpected option emitted: %q", tok)
					}
				}
			}
		}
		if prev := parsePreviousResolvers(out, own); len(prev) != 0 {
			t.Fatalf("rendered file contained non-self nameservers: %v", prev)
		}
		again := renderResolvConf(out, listen)
		if !bytes.Equal(out, again) {
			t.Fatalf("renderResolvConf not idempotent:\nfirst:  %q\nsecond: %q", out, again)
		}
	})
}

func FuzzDecodeState(f *testing.F) {
	const bootID = "11111111-2222-4333-8444-555555555555"
	resolvedSeed, err := encodeResolvedState("zedhub0", bootID)
	if err != nil {
		f.Fatal(err)
	}
	orig := []byte("nameserver 1.1.1.1\n")
	inst := renderResolvConf(orig, netip.MustParseAddr("127.0.0.55"))
	fileSeed, err := encodeFileState(stateRecord{
		version:         stateVersion,
		method:          ModeFile,
		ifname:          "zedhub0",
		listen:          "127.0.0.55:53",
		bootID:          bootID,
		originalMode:    0o644,
		originalUID:     0,
		originalGID:     0,
		originalSHA256:  sha256Hex(orig),
		installedSHA256: sha256Hex(inst),
		originalContent: orig,
	})
	if err != nil {
		f.Fatal(err)
	}
	dupKey, _ := json.Marshal(map[string]any{"method": "systemd-resolved"})
	dupKeyStr := strings.Replace(string(dupKey), "}", `,"method":"systemd-resolved"}`, 1)

	f.Add(resolvedSeed)
	f.Add(fileSeed)
	f.Add([]byte(dupKeyStr))
	f.Add([]byte(`{"method":"systemd-resolved","interface":"zedhub0","boot_id":"` + bootID + `"} trailing`))
	f.Add([]byte(`{"method":"unknown"}`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))
	f.Add([]byte(base64.StdEncoding.EncodeToString(orig)))

	f.Fuzz(func(t *testing.T, data []byte) {
		rec, err := decodeState(data)
		if len(data) == 0 || len(data) > maxStateBytes {
			if !errors.Is(err, errBackupState) {
				t.Fatalf("expected errBackupState for len=%d, got %v", len(data), err)
			}
			return
		}
		if err != nil {
			return
		}
		if rec == nil || !validInterfaceName(rec.ifname) || !isCanonicalUUID(rec.bootID) {
			t.Fatalf("accepted invalid state record: %+v", rec)
		}
		var reencoded []byte
		switch rec.method {
		case ModeResolved:
			reencoded, err = encodeResolvedState(rec.ifname, rec.bootID)
		case ModeFile:
			if rec.version != stateVersion || rec.originalMode > 0o7777 || len(rec.originalContent) > maxOriginalBytes {
				t.Fatalf("accepted out-of-bounds file state: %+v", rec)
			}
			listenAP, apErr := netip.ParseAddrPort(rec.listen)
			if apErr != nil || !validLoopbackListen(listenAP) || listenAP.Port() != 53 {
				t.Fatalf("accepted invalid listen address %q", rec.listen)
			}
			if !equalHash(sha256Hex(rec.originalContent), rec.originalSHA256) || !isHex64Lower(rec.installedSHA256) {
				t.Fatalf("accepted invalid hash in file state")
			}
			reencoded, err = encodeFileState(*rec)
		default:
			t.Fatalf("accepted unknown method %q", rec.method)
		}
		if err != nil {
			t.Fatalf("re-encoding accepted state failed: %v", err)
		}
		reparsed, err := decodeState(reencoded)
		if err != nil {
			t.Fatalf("decoding re-encoded state failed: %v", err)
		}
		if reparsed.method != rec.method ||
			reparsed.version != rec.version ||
			reparsed.ifname != rec.ifname ||
			reparsed.listen != rec.listen ||
			reparsed.bootID != rec.bootID ||
			reparsed.originalMode != rec.originalMode ||
			reparsed.originalUID != rec.originalUID ||
			reparsed.originalGID != rec.originalGID ||
			reparsed.originalSHA256 != rec.originalSHA256 ||
			reparsed.installedSHA256 != rec.installedSHA256 ||
			!bytes.Equal(reparsed.originalContent, rec.originalContent) {
			t.Fatalf("state round-trip mismatch")
		}
	})
}

func FuzzParseResolvers(f *testing.F) {
	f.Add([]byte("nameserver 1.1.1.1 # inline\nnameserver fe80::1%en0\nnameserver 2001:db8::1\r\n"))
	f.Add([]byte("nameserver 127.0.0.1\nnameserver ::1\nnameserver 0.0.0.0\nnameserver 224.0.0.1\nnameserver ::ffff:192.0.2.1\nnameserver fe80::1\nnameserver 2001:db8::1%en0\n"))
	f.Add([]byte("nameserver 1.1.1.1\nnameserver 1.1.1.2\nnameserver 1.1.1.3\nnameserver 1.1.1.4\nnameserver 1.1.1.5\nnameserver 1.1.1.6\nnameserver 1.1.1.7\nnameserver 1.1.1.8\nnameserver 1.1.1.9\n"))
	f.Add([]byte("# comment\n; semicolon\nsearch example.com\n"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxOriginalBytes {
			return
		}
		got := parseResolvers(data)
		if len(got) > maxPreviousResolvers {
			t.Fatalf("returned %d resolvers, max %d", len(got), maxPreviousResolvers)
		}
		seen := make(map[netip.AddrPort]struct{}, len(got))
		var rendered strings.Builder
		for _, ap := range got {
			if !ap.IsValid() || ap.Port() != 53 {
				t.Fatalf("invalid addrport returned: %v", ap)
			}
			addr := ap.Addr()
			if addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
				t.Fatalf("disallowed resolver address returned: %v", ap)
			}
			if addr.Zone() != "" {
				if !addr.Is6() || !addr.IsLinkLocalUnicast() {
					t.Fatalf("unexpected zoned address returned: %v", ap)
				}
			} else if addr.Is6() && addr.IsLinkLocalUnicast() {
				t.Fatalf("zoneless link-local address returned: %v", ap)
			}
			if _, dup := seen[ap]; dup {
				t.Fatalf("duplicate resolver returned: %v", ap)
			}
			seen[ap] = struct{}{}
			rendered.WriteString("nameserver ")
			rendered.WriteString(addr.String())
			rendered.WriteByte('\n')
		}
		reparsed := parseResolvers([]byte(rendered.String()))
		if !slices.Equal(got, reparsed) {
			t.Fatalf("round trip mismatch: %v != %v", got, reparsed)
		}
	})
}
