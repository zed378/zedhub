package sqlite

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func FuzzNormalizeNumericEndpoint(f *testing.F) {
	for _, endpoint := range []string{
		"",
		"198.51.100.1:51820",
		"[2001:db8::1]:1",
		"0.0.0.0:1",
		"[fe80::1%eth0]:1",
		"not-an-endpoint",
		"198.51.100.1:0",
	} {
		f.Add(endpoint)
	}
	f.Add(string(make([]byte, 65)))
	f.Fuzz(func(t *testing.T, endpoint string) {
		// The real input is capped at 64 bytes; this larger fuzz cap exercises its rejection path.
		if len(endpoint) > 1024 {
			return
		}
		got, err := normalizeNumericEndpoint(endpoint)
		if err != nil {
			return
		}
		if endpoint == "" {
			if got != "" {
				t.Fatalf("empty endpoint normalized to %q", got)
			}
			return
		}
		if len(endpoint) > 64 {
			t.Fatalf("accepted overlong endpoint (%d bytes)", len(endpoint))
		}
		parsed, parseErr := netip.ParseAddrPort(got)
		if parseErr != nil || !parsed.IsValid() || parsed.Port() == 0 || parsed.Addr().Zone() != "" || parsed.Addr().IsUnspecified() || parsed.Addr().IsMulticast() || parsed.Addr().Is4In6() {
			t.Fatalf("accepted endpoint normalized to invalid address %q: %v", got, parseErr)
		}
	})
}

func FuzzDecodeTimeIDCursor(f *testing.F) {
	f.Add(encodeTimeIDCursor(-1, store.ID{15: 1}))
	canonical := encodeTimeIDCursor(0, store.ID{15: 1})
	f.Add(canonical)
	f.Add(canonical[:4] + "\n" + canonical[4:])
	f.Add(canonical + "\r\n")
	for _, timestamp := range []string{"+0", "-0", "00", "01", "-01"} {
		f.Add(base64.RawURLEncoding.EncodeToString([]byte(timestamp + ":" + (store.ID{15: 1}).String())))
	}
	f.Add("")
	f.Add("not-base64")
	f.Add("MTowMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDE")
	f.Fuzz(func(t *testing.T, cursor string) {
		// The target itself stays small; the parser must reject beyond its 76-byte wire bound.
		if len(cursor) > 512 {
			return
		}
		ts, id, err := decodeTimeIDCursor(cursor)
		if err != nil {
			if !errors.Is(err, store.ErrInvalidInput) {
				t.Fatalf("invalid cursor returned unexpected error class: %v", err)
			}
			return
		}
		reencoded := encodeTimeIDCursor(ts, id)
		if reencoded != cursor {
			t.Fatal("accepted cursor has a noncanonical encoding (ADR-062/AB-04)")
		}
		gotTS, gotID, err := decodeTimeIDCursor(reencoded)
		if err != nil || gotTS != ts || gotID != id {
			t.Fatalf("accepted cursor did not round-trip: got (%d, %s, %v), want (%d, %s)", gotTS, gotID, err, ts, id)
		}
	})
}

func FuzzSQLiteFixedWidthDecoders(f *testing.F) {
	f.Add(make([]byte, 4))
	f.Add(make([]byte, 16))
	f.Add(make([]byte, 32))
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, raw []byte) {
		// SQL BLOB decoder inputs remain small even when the fuzz corpus mutates their length.
		if len(raw) > 64 {
			return
		}
		if _, err := bytesToID(raw); (len(raw) == 16) != (err == nil) {
			t.Fatalf("bytesToID length %d returned %v", len(raw), err)
		}
		if _, err := bytesTo32(raw); (len(raw) == 32) != (err == nil) {
			t.Fatalf("bytesTo32 length %d returned %v", len(raw), err)
		}
		if _, err := bytesTo4(raw); (len(raw) == 4) != (err == nil) {
			t.Fatalf("bytesTo4 length %d returned %v", len(raw), err)
		}
		if _, err := bytesTo16(raw); (len(raw) == 16) != (err == nil) {
			t.Fatalf("bytesTo16 length %d returned %v", len(raw), err)
		}
	})
}
