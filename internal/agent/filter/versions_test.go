package filter

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// Every supported version has its own captures, so that a version cannot enter
// the list on the evidence of another one (ADR-100, ADR-227).
func TestAB10_AB11_CapturesOfEveryVersion(t *testing.T) {
	const table, ifname = "zhlab-smoke", "zhlab-wg"
	for _, version := range supportedNFTVersions {
		t.Run(version, func(t *testing.T) {
			dir := filepath.Join("testdata", version)
			if version == "1.1.6" {
				dir = "testdata"
			}
			read := func(name string) []byte {
				raw, err := os.ReadFile(filepath.Join(dir, name+".json"))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(raw, []byte(`"version": "`+version+`"`)) {
					t.Fatalf("%s was captured with another version", name)
				}
				return raw
			}

			structure := read("structure")
			if _, err := parseAndVerifyStructureJSON(structure, table, ifname); err != nil {
				t.Fatalf("structure: %v", err)
			}
			for name, change := range map[string][2]string{
				"verdict": {`{"drop": null}`, `{"accept": null}`},
				"version": {`"version": "` + version + `"`, `"version": "1.1.4"`},
			} {
				changed := bytes.Replace(structure, []byte(change[0]), []byte(change[1]), 1)
				if bytes.Equal(changed, structure) {
					t.Fatalf("%s: change not applied", name)
				}
				if _, err := parseAndVerifyStructureJSON(changed, table, ifname); !errors.Is(err, ErrReadbackMismatch) {
					t.Errorf("changed %s accepted: %v", name, err)
				}
			}

			open, err := ParseAndVerifyTableJSON(read("open"), table, ifname)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if err := VerifyStaticSets(open, fixturePolicy(), ifname); err != nil {
				t.Fatalf("open sets: %v", err)
			}
			if VerifyStaticSets(open, admission.FilterPolicy{}, ifname) == nil {
				t.Error("sets of another policy accepted")
			}

			sets, err := filepath.Glob(filepath.Join(dir, "set-*.json"))
			if err != nil || len(sets) != 9 {
				t.Fatalf("set captures = %d, %v", len(sets), err)
			}
			for _, path := range sets {
				name := strings.TrimSuffix(filepath.Base(path), ".json")
				set, err := parseAndVerifySetJSON(read(name), table, ifname, strings.TrimPrefix(name, "set-"))
				if err != nil || len(set.Elem) == 0 {
					t.Errorf("%s: %d elements, %v", name, len(set.Elem), err)
				}
			}

			if err := verifyNATListing(read("nat"), table+"_nat", ifname, fixturePolicy()); err != nil {
				t.Errorf("nat: %v", err)
			}
		})
	}
}
