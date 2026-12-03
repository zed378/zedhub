package filter

import (
	"encoding/json"
	"testing"
)

// schemaFixture isolates metadata validation from privileged nft execution
// (P1-09, AB-04). It is not evidence of packet-rule verification.
func schemaFixture() nftJSONRoot {
	r := nftJSONRoot{NFTables: []nftJSONEntry{{Table: &nftJSONTable{Family: "inet", Name: "zhlab-unit"}}}}
	for name, spec := range expectedBaseChains {
		prio := spec.prio
		r.NFTables = append(r.NFTables, nftJSONEntry{Chain: &nftJSONChain{Family: "inet", Table: "zhlab-unit", Name: name, Type: "filter", Hook: spec.hook, Prio: &prio, Policy: "accept"}})
	}
	for _, name := range expectedRegularChains {
		r.NFTables = append(r.NFTables, nftJSONEntry{Chain: &nftJSONChain{Family: "inet", Table: "zhlab-unit", Name: name}})
	}
	for name, size := range expectedSets {
		sz := size
		s := &nftJSONSet{Family: "inet", Table: "zhlab-unit", Name: name, Size: &sz}
		if name == "gate_open" {
			s.Flags = []string{"timeout"}
		}
		if name == "live4" || name == "live6" {
			timeout, gc := 5, 1
			s.Flags = []string{"dynamic", "timeout"}
			s.Timeout = &timeout
			s.GCInterval = &gc
		}
		r.NFTables = append(r.NFTables, nftJSONEntry{Set: s})
	}
	return r
}

func TestReadbackMetadataBounds(t *testing.T) {
	for _, name := range []string{"valid", "priority", "size", "live-count", "family", "truncated", "oversize"} {
		t.Run(name, func(t *testing.T) {
			r := schemaFixture()
			for i := range r.NFTables {
				e := &r.NFTables[i]
				if name == "priority" && e.Chain != nil && e.Chain.Prio != nil {
					p := -449
					e.Chain.Prio = &p
				}
				if e.Set != nil && e.Set.Name == "live4" {
					switch name {
					case "size":
						n := 2049
						e.Set.Size = &n
					case "live-count":
						e.Set.Elem = make([]json.RawMessage, 2049)
						for j := range e.Set.Elem {
							e.Set.Elem[j] = json.RawMessage(`0`)
						}
					}
				}
				if name == "family" && e.Set != nil && e.Set.Name == "self4" {
					e.Set.Elem = []json.RawMessage{json.RawMessage(`"fd00::1"`)}
				}
			}
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if name == "truncated" {
				b = b[:len(b)-1]
			}
			if name == "oversize" {
				b = make([]byte, MaxNFTReadbackBytes+1)
			}
			_, err = ParseAndVerifyTableJSON(b, "zhlab-unit")
			if (err == nil) != (name == "valid") {
				t.Fatalf("unexpected acceptance: %v", err)
			}
		})
	}
}
