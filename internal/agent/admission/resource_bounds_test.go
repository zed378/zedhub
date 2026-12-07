package admission

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
)

// ADR-046/090 and AB-04: a complete valid maximum view must be accepted,
// while one extra peer or grant must not produce an installation plan.
func TestAB04_AdmissionResourceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		peers  int
		grants int
		valid  bool
	}{
		{"maximum", 49, 49, true},
		{"extra-peer", 50, 49, false},
		{"extra-grant", 49, 50, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view, local := candidate()
			view.Peers = nil
			for i := range tc.peers {
				view.Peers = append(view.Peers, PeerConfig{
					NodeID:              fmt.Sprintf("33333333-3333-4333-8333-%012x", i),
					NodePublicKey:       [32]byte{byte(i + 2)},
					AllowedIPs:          []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("100.64.0.%d/32", i+2))},
					LifecycleState:      LifecycleActive,
					NodeKeyExpiresUnixS: 10000,
					MayInitiateEcho:     true,
				})
			}
			for i := range tc.grants {
				peer := view.Peers[i%tc.peers]
				view.InboundGrants = append(view.InboundGrants, InboundGrant{
					GrantID: fmt.Sprintf("grant-%d", i), SourceNodeID: peer.NodeID, SourceIPs: peer.AllowedIPs,
				})
			}
			plan, err := ValidateView(view, local)
			if !tc.valid {
				if !errors.Is(err, ErrInvalidView) || plan != nil {
					t.Fatalf("over-limit view returned plan=%v, error=%v", plan != nil, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Peers) != 49 || len(plan.Filter.Peer4) != 49 || len(plan.Filter.GrantIn4) != 49 || len(plan.Filter.GrantOut4) != 49 {
				t.Fatal("maximum view lost authorized peers or grants")
			}
		})
	}
}
