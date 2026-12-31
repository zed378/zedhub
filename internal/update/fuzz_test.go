package update

import (
	"bytes"
	"encoding/json"
	"testing"
)

// Catches: panics, unbounded allocations, or accepted unsafe entries in ParseManifest (AB-04).
func FuzzParseManifest(f *testing.F) {
	digest := sha256Hex([]byte("seed"))
	valid := []byte(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":4,"sha256":"` + digest + `"}]}`)
	f.Add(valid)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schemaVersion":1,"version":"1.2.0","files":[]}`))
	f.Add([]byte(`{"schemaVersion":1,"version":"1.2.0","VERSION":"1.2.0","files":[]}`))
	f.Add([]byte(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"../zedhubd","size":4,"sha256":"` + digest + `"}]}`))
	f.Add(bytes.Repeat([]byte("a"), 128))

	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseManifest(data)
		if err != nil {
			return
		}
		if len(data) > MaxManifestBytes {
			t.Fatalf("accepted oversized manifest of %d bytes", len(data))
		}
		if m.SchemaVersion != ManifestSchemaVersion {
			t.Fatalf("accepted schemaVersion %d", m.SchemaVersion)
		}
		if _, err := ParseVersion(m.Version); err != nil {
			t.Fatalf("accepted invalid version %q: %v", m.Version, err)
		}
		if len(m.Files) == 0 || len(m.Files) > MaxFiles {
			t.Fatalf("accepted file count %d", len(m.Files))
		}
		// Re-encoding and re-parsing an accepted manifest must succeed.
		roundTrip, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("Marshal accepted manifest: %v", err)
		}
		if _, err := ParseManifest(roundTrip); err != nil {
			t.Fatalf("ParseManifest rejected its own re-encoded output: %v", err)
		}
	})
}

// Catches: panics or inconsistent round-trip/ordering in ParseVersion (AB-04).
func FuzzParseVersion(f *testing.F) {
	for _, seed := range []string{
		"0.0.0",
		"1.2.3",
		"1.2.3-rc.1",
		"1.2.3-alpha.1.2",
		"dev",
		"0.0.0~dev.abc1234",
		"v1.2.3",
		"01.2.3",
		"1.2",
		"",
		"1.2.3+build.1",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		v, err := ParseVersion(raw)
		if err != nil {
			return
		}
		if CompareVersions(v, v) != 0 {
			t.Fatalf("CompareVersions(%q, %q) != 0", v.String(), v.String())
		}
		reparsed, err := ParseVersion(v.String())
		if err != nil {
			t.Fatalf("ParseVersion(%q) failed on canonical String(): %v", v.String(), err)
		}
		if CompareVersions(v, reparsed) != 0 {
			t.Fatalf("round-trip changed version: %q != %q", v.String(), reparsed.String())
		}
	})
}
