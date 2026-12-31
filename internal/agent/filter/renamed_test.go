package filter

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// AB-10 (ADR-239): only an intact table of an interface that is gone may be
// replaced, and only with protected state of this agent.
func TestAB10_ManagerReplacesTableOfRenamedInterface(t *testing.T) {
	renamed := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte(`"zhlab-wg"`), []byte(`"zhlab-old"`)) }
	for name, tc := range map[string]struct {
		table    func([]byte) []byte
		owned    bool
		present  bool
		linkErr  error
		replaced bool
	}{
		"interface gone":         {table: renamed, owned: true, replaced: true},
		"no protected state":     {table: renamed},
		"interface still exists": {table: renamed, owned: true, present: true},
		"interfaces unknown":     {table: renamed, owned: true, linkErr: errors.New("synthetic")},
		"changed rule": {owned: true, table: func(b []byte) []byte {
			return bytes.Replace(renamed(b), []byte(`"drop": null`), []byte(`"accept": null`), 1)
		}},
		"two interfaces": {owned: true, table: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"zhlab-wg"`), []byte(`"zhlab-old"`), 1)
		}},
		"own interface, changed rule": {owned: true, table: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"drop": null`), []byte(`"accept": null`), 1)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			m, dir := testNFTManager(t, "")
			asked := ""
			m.linkPresent = func(link string) (bool, error) {
				asked = link
				return tc.present, tc.linkErr
			}
			// The gate of a killed agent can still be open.
			if err := os.WriteFile(filepath.Join(dir, "state"), tc.table(readFixture(t, "open")), 0o600); err != nil {
				t.Fatal(err)
			}
			err := m.EnsureClosedTable(context.Background(), tc.owned)
			calls := helperCalls(t, dir)
			if !tc.replaced {
				if !errors.Is(err, ErrOwnershipCollision) {
					t.Fatalf("got %v", err)
				}
				if strings.Contains(calls, "-f -") {
					t.Fatal("a refused table was changed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if asked != "zhlab-old" {
				t.Fatalf("looked for interface %q", asked)
			}
			// One transaction: no moment without a table between the two.
			if strings.Count(calls, "-f -") != 1 || !strings.Contains(calls, "delete table inet zhlab-smoke\ntable inet zhlab-smoke {") {
				t.Fatal("the table was not replaced in one transaction")
			}
			if err := m.CloseGate(context.Background()); err != nil {
				t.Fatalf("new table: %v", err)
			}
		})
	}
}

func TestLinkPresent(t *testing.T) {
	present, err := linkPresent("zhlab-absent")
	if err != nil || present {
		t.Fatalf("absent interface: %v, %v", present, err)
	}
}
