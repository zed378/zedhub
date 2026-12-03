package abuse

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
)

func filterReadbackFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../internal/agent/filter/testdata/closed.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = filter.ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg"); err != nil {
		t.Fatal(err)
	}
	return b
}

// AB-04: bounded readback rejects malformed, oversized and unknown objects.
func TestAB04_FilterReadbackBounds(t *testing.T) {
	b := filterReadbackFixture(t)
	for _, raw := range [][]byte{b[:len(b)/2], make([]byte, filter.MaxNFTReadbackBytes+1), []byte(`{"nftables":[{"unknown":{}}]}`)} {
		if _, err := filter.ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg"); err == nil {
			t.Fatal("hostile readback accepted")
		}
	}
}

// AB-10: a missing deny action cannot establish a verified deny barrier.
func TestAB10_FilterMissingDenyBarrier(t *testing.T) {
	b := filterReadbackFixture(t)
	b = bytes.Replace(b, []byte(`, {"drop": null}`), nil, 1)
	if _, err := filter.ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg"); err == nil {
		t.Fatal("missing deny accepted")
	}
}

// AB-11: altered echo authorization predicates are rejected without packets;
// the backend packet matrix remains a separate Linux lab requirement.
func TestAB11_FilterAlteredEchoGrant(t *testing.T) {
	b := filterReadbackFixture(t)
	b = bytes.Replace(b, []byte(`"@grant_in4"`), []byte(`"@peer4"`), 1)
	if _, err := filter.ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg"); err == nil {
		t.Fatal("widened predicate accepted")
	}
	s, err := filter.ParseAndVerifyTableJSON(filterReadbackFixture(t), "zhlab-smoke", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	if filter.VerifyStaticSets(s, admission.FilterPolicy{}, "zhlab-wg") == nil {
		t.Fatal("closed gate verified open")
	}
}

// AB-21: malformed kernel expressions must not echo packet/secret sentinels.
func TestAB21_FilterReadbackDiagnostics(t *testing.T) {
	const sentinel = "synthetic-filter-payload-canary"
	b := bytes.Replace(filterReadbackFixture(t), []byte(`"@grant_in4"`), []byte(`"`+sentinel+`"`), 1)
	_, err := filter.ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg")
	if err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatal("unsafe filter diagnostic")
	}
}
