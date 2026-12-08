package filter

import (
	"testing"
)

// AB-10 / ADR-055: untrusted identifiers must be rejected before rendering
// any transaction, and repeated rendering must preserve the closed plan.
func FuzzFilterIdentifiers(f *testing.F) {
	f.Add("zhlab-fuzz", "zhlab-wg")
	f.Add("bad; flush ruleset", "bad\n")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, table, ifname string) {
		if len(table) > MaxTableNameBytes+1 || len(ifname) > MaxInterfaceNameBytes+1 {
			return
		}
		plan, err := RenderCreateClosedTable(table, ifname)
		valid := ValidateTableName(table) == nil && ValidateInterfaceName(ifname) == nil
		if !valid {
			if err == nil || plan != "" {
				t.Fatal("invalid identifier produced a transaction")
			}
			return
		}
		again, againErr := RenderCreateClosedTable(table, ifname)
		if err != nil || againErr != nil || plan == "" || plan != again {
			t.Fatal("closed plan rendering is not deterministic")
		}
	})
}
