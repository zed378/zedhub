package backup

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzParseRecipients(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("# comment\n"))
	f.Add([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock\n"))
	f.Add([]byte("age1notvalid\n"))
	f.Add([]byte(strings.Repeat("a", MaxKeyFileBytes+1)))

	f.Fuzz(func(t *testing.T, data []byte) {
		recs, err := ParseRecipients(bytes.NewReader(data))
		if err != nil {
			if len(data) > 0 && strings.Contains(err.Error(), string(data)) && len(data) >= 8 {
				t.Fatalf("error leaked input")
			}
			return
		}
		if len(recs) == 0 || len(recs) > MaxRecipients {
			t.Fatalf("invalid recipient count: %d", len(recs))
		}
	})
}

func FuzzParseIdentities(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("# comment\n"))
	f.Add([]byte("AGE-SECRET-KEY-1INVALID\n"))
	f.Add([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
	f.Add([]byte(strings.Repeat("a", MaxKeyFileBytes+1)))

	f.Fuzz(func(t *testing.T, data []byte) {
		ids, err := ParseIdentities(bytes.NewReader(data))
		if err != nil {
			if len(data) > 0 && strings.Contains(err.Error(), string(data)) && len(data) >= 8 {
				t.Fatalf("error leaked input")
			}
			return
		}
		if len(ids) == 0 || len(ids) > MaxIdentities {
			t.Fatalf("invalid identity count: %d", len(ids))
		}
	})
}

func FuzzParseMarker(f *testing.F) {
	f.Add([]byte("20261231T144621Z"))
	f.Add([]byte(""))
	f.Add([]byte("20261231T144621Z\n"))
	f.Add([]byte("20261331T144621Z"))
	f.Add([]byte(strings.Repeat("9", MaxMarkerBytes+1)))

	f.Fuzz(func(t *testing.T, data []byte) {
		stamp, err := ParseMarker(data)
		if err != nil {
			return
		}
		if len(data) > MaxMarkerBytes || stamp != string(data) {
			t.Fatalf("unexpected marker parse result: %q", stamp)
		}
	})
}
