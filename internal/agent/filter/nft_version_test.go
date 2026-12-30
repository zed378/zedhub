package filter

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAB10_ParseNFTVersionStrict(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  error
	}{
		{name: "exact version", input: []byte("nftables v1.1.6\n")},
		{name: "build metadata", input: []byte("nftables v1.1.6 (Lester Gooch #5)\n")},
		{name: "Debian 13 and Fedora 43", input: []byte("nftables v1.1.3 (Commodore Bullmoose #4)\n")},
		{name: "Ubuntu 24.04", input: []byte("nftables v1.0.9 (Old Doc Yak #3)\n"), want: ErrUnsupportedNFTVersion},
		{name: "between two supported versions", input: []byte("nftables v1.1.4\n"), want: ErrUnsupportedNFTVersion},
		{name: "two spaces", input: []byte("nftables v1.1.6  (build)\n"), want: ErrUnsupportedNFTVersion},
		{name: "empty metadata", input: []byte("nftables v1.1.6 ()\n"), want: ErrUnsupportedNFTVersion},
		{name: "trailing space", input: []byte("nftables v1.1.6 \n"), want: ErrUnsupportedNFTVersion},
		{name: "no version", input: []byte("nftables v (build)\n"), want: ErrUnsupportedNFTVersion},
		{name: "wrong patch", input: []byte("nftables v1.1.5\n"), want: ErrUnsupportedNFTVersion},
		{name: "version prefix collision", input: []byte("nftables v1.1.60 (build)\n"), want: ErrUnsupportedNFTVersion},
		{name: "unknown format", input: []byte("version 1.1.6\n"), want: ErrUnsupportedNFTVersion},
		{name: "extra line", input: []byte("nftables v1.1.6\nextra\n"), want: ErrUnsupportedNFTVersion},
		{name: "tab separator", input: []byte("nftables v1.1.6\t(build)\n"), want: ErrUnsupportedNFTVersion},
		{name: "empty", input: nil, want: ErrUnsupportedNFTVersion},
		{name: "oversized", input: []byte(strings.Repeat("x", maxNFTVersionOutputBytes+1)), want: ErrUnsupportedNFTVersion},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := parseNFTVersion(test.input)
			if test.want == nil && err != nil {
				t.Fatalf("parseNFTVersion() error = %v", err)
			}
			if test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("parseNFTVersion() error = %v, want %v", err, test.want)
			}
		})
	}
}

func FuzzParseNFTVersion(f *testing.F) {
	for _, seed := range []string{
		"nftables v1.1.6\n",
		"nftables v1.1.6 (Lester Gooch #5)\n",
		"nftables v1.1.60\n",
		"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		_ = parseNFTVersion(input)
	})
}

func TestAB10_ManagerChecksNFTVersionBeforeMutation(t *testing.T) {
	m, dir := testNFTManager(t, "")
	if err := m.EnsureClosedTable(t.Context(), false); err != nil {
		t.Fatalf("EnsureClosedTable() error = %v", err)
	}
	calls := helperCalls(t, dir)
	versionIndex := strings.Index(calls, "--version")
	writeIndex := strings.Index(calls, "-f -")
	if versionIndex < 0 || writeIndex < 0 || versionIndex > writeIndex {
		t.Fatalf("version probe must precede ruleset writes, calls: %q", calls)
	}
}

func TestAB10_ManagerDoesNotWriteForMalformedVersion(t *testing.T) {
	for _, version := range [][]byte{
		[]byte("nftables v1.1.60\n"),
		[]byte("nftables v1.1.6\nextra\n"),
		bytesOfVersionOutputLimit(),
	} {
		t.Run(strings.TrimSpace(string(version)), func(t *testing.T) {
			m, dir := testNFTManager(t, "")
			if err := os.WriteFile(filepath.Join(dir, "version"), version, 0600); err != nil {
				t.Fatal(err)
			}
			err := m.EnsureClosedTable(t.Context(), false)
			if !errors.Is(err, ErrUnsupportedNFTVersion) {
				t.Fatalf("EnsureClosedTable() error = %v, want ErrUnsupportedNFTVersion", err)
			}
			if strings.Contains(helperCalls(t, dir), "-f -") {
				t.Fatal("ruleset write attempted after malformed version output")
			}
		})
	}
}

func bytesOfVersionOutputLimit() []byte {
	return []byte(strings.Repeat("x", maxNFTVersionOutputBytes+1))
}

// ADR-100 / Hard rule 16: nft -j readback must declare json_schema_version 1
// and supported nftables version 1.1.6; missing or mismatched metainfo fails closed.
func TestAB10_ParseAndVerifyTableJSONRequiresSupportedMetainfo(t *testing.T) {
	closed := readFixture(t, "closed")
	if _, err := ParseAndVerifyTableJSON(closed, "zhlab-smoke", "zhlab-wg"); err != nil {
		t.Fatalf("baseline fixture rejected: %v", err)
	}

	// Same supported nftables version and schema with a different distro release name stays valid.
	otherRelease := bytes.Replace(closed, []byte(`"release_name": "Commodore Bullmoose #7"`), []byte(`"release_name": "Custom Build"`), 1)
	if _, err := ParseAndVerifyTableJSON(otherRelease, "zhlab-smoke", "zhlab-wg"); err != nil {
		t.Fatalf("valid 1.1.6 metainfo with different release_name rejected: %v", err)
	}

	// Omitted metainfo must fail closed rather than bypassing version and schema checks.
	noMeta := bytes.Replace(closed, []byte(`{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, `), nil, 1)
	if bytes.Equal(noMeta, closed) {
		t.Fatal("test setup failed to strip metainfo")
	}
	if _, err := ParseAndVerifyTableJSON(noMeta, "zhlab-smoke", "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("readback without metainfo accepted: err = %v, want ErrReadbackMismatch", err)
	}

	for _, ver := range []string{"1.0.9", "1.1.2", "1.1.4", "1.1.5", "1.1.7", "1.1.60", "1.2.0", ""} {
		mutated := bytes.Replace(closed, []byte(`"version": "1.1.6"`), []byte(`"version": "`+ver+`"`), 1)
		if _, err := ParseAndVerifyTableJSON(mutated, "zhlab-smoke", "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) {
			t.Fatalf("unsupported metainfo version %q accepted: err = %v, want ErrReadbackMismatch", ver, err)
		}
	}

	for _, schema := range []string{"0", "2"} {
		mutated := bytes.Replace(closed, []byte(`"json_schema_version": 1`), []byte(`"json_schema_version": `+schema), 1)
		if _, err := ParseAndVerifyTableJSON(mutated, "zhlab-smoke", "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) {
			t.Fatalf("unsupported json_schema_version %s accepted: err = %v, want ErrReadbackMismatch", schema, err)
		}
	}
}
