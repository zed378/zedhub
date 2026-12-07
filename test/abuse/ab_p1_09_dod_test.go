package abuse

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/wg"
)

func p109DoDView() (admission.View, admission.LocalIdentity) {
	local := admission.LocalIdentity{NetworkID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222", NodePublicKey: [32]byte{1}}
	v := admission.View{
		NetworkID: local.NetworkID, RecipientNodeID: local.NodeID,
		HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, IsSnapshot: true,
		LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 4600,
		Self: admission.SelfConfig{NetworkID: local.NetworkID, NodeID: local.NodeID,
			NodePublicKey: local.NodePublicKey, LifecycleState: admission.LifecycleActive,
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00::1/128")}, NodeKeyExpiresUnixS: 10000},
		Peers: []admission.PeerConfig{
			{NodeID: "33333333-3333-4333-8333-333333333333", NodePublicKey: [32]byte{2},
				LifecycleState: admission.LifecycleActive, NodeKeyExpiresUnixS: 10000,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd00::2/128")}},
			{NodeID: "44444444-4444-4444-8444-444444444444", NodePublicKey: [32]byte{3},
				LifecycleState: admission.LifecycleActive, NodeKeyExpiresUnixS: 10000,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("fd00::3/128")}},
		},
	}
	return v, local
}

// AB-03/11/12: widening one peer to another peer's address or deriving a grant
// from reciprocal visibility must fail at the admission-to-device boundary.
func TestAB03_AB11_AB12_P109DoDPerPeerAuthority(t *testing.T) {
	for _, permitted := range []bool{false, true} {
		t.Run(map[bool]string{false: "visibility-only", true: "separate-directions"}[permitted], func(t *testing.T) {
			v, local := p109DoDView()
			if permitted {
				v.Peers[0].MayInitiateEcho = true
				v.InboundGrants = []admission.InboundGrant{{GrantID: "inbound-only", SourceNodeID: v.Peers[1].NodeID,
					SourceIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("fd00::3/128")}}}
			}
			plan, err := admission.ValidateView(v, local)
			if err != nil {
				t.Fatal(err)
			}
			key, err := wg.NewPrivateKey([32]byte{9})
			if err != nil {
				t.Fatal(err)
			}
			device, err := wg.BuildDeviceSpec(key, 51820, plan)
			if err != nil {
				t.Fatal(err)
			}
			if err := wg.ValidateDeviceSpec(device); err != nil {
				t.Fatal(err)
			}
			wantIPs := map[[32]byte][]netip.Prefix{
				{2}: {netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd00::2/128")},
				{3}: {netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("fd00::3/128")},
			}
			if len(device.Peers) != 2 {
				t.Fatal("visible peer set changed")
			}
			for _, peer := range device.Peers {
				want, ok := wantIPs[peer.PublicKey]
				if !ok || !reflect.DeepEqual(peer.AllowedIPs, want) {
					t.Fatal("device peer address ownership changed")
				}
				delete(wantIPs, peer.PublicKey)
			}
			if len(wantIPs) != 0 {
				t.Fatal("device omitted a peer")
			}
			p := plan.Filter
			if !permitted {
				if len(p.GrantIn4)+len(p.GrantIn6)+len(p.GrantOut4)+len(p.GrantOut6) != 0 {
					t.Fatal("visibility granted initiation")
				}
				return
			}
			if !reflect.DeepEqual(p.GrantOut4, []admission.AddressPair4{{Src: netip.MustParseAddr("100.64.0.1"), Dst: netip.MustParseAddr("100.64.0.2")}}) ||
				!reflect.DeepEqual(p.GrantOut6, []admission.AddressPair6{{Src: netip.MustParseAddr("fd00::1"), Dst: netip.MustParseAddr("fd00::2")}}) ||
				!reflect.DeepEqual(p.GrantIn4, []admission.AddressPair4{{Src: netip.MustParseAddr("100.64.0.3"), Dst: netip.MustParseAddr("100.64.0.1")}}) ||
				!reflect.DeepEqual(p.GrantIn6, []admission.AddressPair6{{Src: netip.MustParseAddr("fd00::3"), Dst: netip.MustParseAddr("fd00::1")}}) {
				t.Fatal("permission crossed peer, family or direction")
			}
		})
	}
}

// AB-03/12/15: a valid host prefix is insufficient when its identity binding
// is wrong; no rejected candidate may yield an installable plan (P1-09).
func TestAB03_AB12_AB15_P109DoDRejectForeignAuthority(t *testing.T) {
	mutations := map[string]func(*admission.View){
		"foreign-envelope":  func(v *admission.View) { v.NetworkID = "55555555-5555-4555-8555-555555555555" },
		"foreign-self":      func(v *admission.View) { v.Self.NetworkID = "55555555-5555-4555-8555-555555555555" },
		"foreign-recipient": func(v *admission.View) { v.RecipientNodeID = v.Peers[0].NodeID },
		"other-peer-source": func(v *admission.View) {
			v.InboundGrants = []admission.InboundGrant{{GrantID: "wrong-owner", SourceNodeID: v.Peers[0].NodeID, SourceIPs: v.Peers[1].AllowedIPs}}
		},
		"undisclosed-source": func(v *admission.View) {
			v.InboundGrants = []admission.InboundGrant{{GrantID: "unknown", SourceNodeID: "55555555-5555-4555-8555-555555555555", SourceIPs: v.Peers[0].AllowedIPs}}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			v, local := p109DoDView()
			mutate(&v)
			if plan, err := admission.ValidateView(v, local); err == nil || plan != nil {
				t.Fatal("foreign authority produced an admission plan")
			}
		})
	}
	for name, lifecycle := range map[string]admission.NodeLifecycleState{
		"unspecified": admission.LifecycleUnspecified,
		"pending":     admission.LifecyclePending,
		"expired":     admission.LifecycleExpired,
		"disabled":    admission.LifecycleDisabled,
		"removed":     admission.LifecycleRemoved,
	} {
		for _, target := range []string{"self", "peer"} {
			t.Run(target+"-"+name, func(t *testing.T) {
				v, local := p109DoDView()
				if target == "self" {
					v.Self.LifecycleState = lifecycle
				} else {
					v.Peers[0].LifecycleState = lifecycle
				}
				if plan, err := admission.ValidateView(v, local); err == nil || plan != nil {
					t.Fatal("inactive identity produced an admission plan")
				}
			})
		}
	}
}

// AB-13: dropping either the self-key or peer-key cutoff, or extending a lease
// at its exact deadline, would revive expired authority (ADR-045, P1-09).
func TestAB13_P109DoDEarliestCutoff(t *testing.T) {
	for _, tc := range []struct {
		name                                      string
		selfExpiry, peerExpiry, wall, wantSeconds int64
	}{
		{"lease", 10000, 10000, 1000, 3600},
		{"self-key", 1400, 10000, 1000, 100},
		{"peer-key", 10000, 1400, 1000, 100},
		{"slow-clock-peer", 10000, 1400, 500, 100},
		{"self-at-cutoff", 1300, 10000, 1000, 0},
		{"peer-at-cutoff", 10000, 1300, 1000, 0},
		{"lease-at-cutoff", 10000, 10000, 4600, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, local := p109DoDView()
			v.Self.NodeKeyExpiresUnixS = tc.selfExpiry
			v.Peers[1].NodeKeyExpiresUnixS = tc.peerExpiry
			plan, err := admission.ValidateView(v, local)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(8000, 0)
			deadline, ok := admission.ComputeSnapshotDeadline(plan, now, tc.wall)
			if tc.wantSeconds == 0 {
				if ok {
					t.Fatal("expired authority obtained a deadline")
				}
				return
			}
			if !ok || deadline.Sub(now) != time.Duration(tc.wantSeconds)*time.Second {
				t.Fatal("deadline ignored the earliest validity bound")
			}
			if admission.ComputeGateTTL(deadline, deadline, plan.EarliestKeyExpiryUnixS, tc.wall) != 0 {
				t.Fatal("gate can reopen at its monotonic cutoff")
			}
		})
	}
}
