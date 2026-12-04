package filter

import (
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
