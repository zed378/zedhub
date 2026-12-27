package sqlite

import (
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/controller/policy"
	"github.com/zed378/zedhub/internal/controller/store"
)

// One node with too many rules sees nobody. The nodes that still see it must not
// get a relay token for it either.
func TestAB12_RelayNeedsBothViews(t *testing.T) {
	facts := policy.Facts{IPv4Prefix: netip.MustParsePrefix("100.64.1.0/24"), IPv6Prefix: netip.MustParsePrefix("fd12:3456:789a::/48")}
	var all []policy.Selector
	for i := range byte(policy.MaxNodes) {
		n := policy.Node{ID: store.ID{6: 0x40, 8: 0x80, 15: i + 1}, IPv4: netip.AddrFrom4([4]byte{100, 64, 1, i + 1}),
			IPv6: netip.AddrFrom16([16]byte{0xfd, 0x12, 0x34, 0x56, 0x78, 0x9a, 15: i + 1})}
		facts.Nodes = append(facts.Nodes, n)
		all = append(all, policy.Selector{Kind: policy.KindNode, ID: n.ID})
	}
	see := func(peers int) (bool, bool) {
		t.Helper()
		var doc policy.Document
		for _, proto := range []policy.Protocol{policy.Echo, policy.TCP, policy.UDP} {
			r := policy.Rule{Sources: all[1 : 1+peers], Destinations: all[:1], Protocol: proto}
			if proto != policy.Echo {
				r.Ports = []policy.PortRange{{From: 1, To: 1}}
			}
			doc.Allow = append(doc.Allow, r)
		}
		p, err := policy.Apply(&doc, facts)
		if err != nil {
			t.Fatal(err)
		}
		hub, leaf := facts.Nodes[0].ID, facts.Nodes[1].ID
		ab, err := seeEachOther(p, hub, leaf)
		if err != nil {
			t.Fatal(err)
		}
		ba, err := seeEachOther(p, leaf, hub)
		if err != nil {
			t.Fatal(err)
		}
		return ab, ba
	}
	if ab, ba := see(42); !ab || !ba {
		t.Errorf("252 rules: %t, %t", ab, ba)
	}
	if ab, ba := see(43); ab || ba {
		t.Errorf("258 rules: %t, %t", ab, ba)
	}
}
