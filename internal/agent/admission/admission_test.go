package admission

import (
	"errors"
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func candidate() (View, LocalIdentity) {
	local := LocalIdentity{NetworkID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222", NodePublicKey: [32]byte{1}}
	v := View{NetworkID: local.NetworkID, RecipientNodeID: local.NodeID, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, IsSnapshot: true, LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 4600,
		Self:  SelfConfig{NetworkID: local.NetworkID, NodeID: local.NodeID, NodePublicKey: local.NodePublicKey, LifecycleState: LifecycleActive, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00::1/128")}, NodeKeyExpiresUnixS: 10000},
		Peers: []PeerConfig{{NodeID: "33333333-3333-4333-8333-333333333333", NodePublicKey: [32]byte{2}, LifecycleState: LifecycleActive, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd00::2/128")}, NodeKeyExpiresUnixS: 10000}}}
	return v, local
}

func TestAB03AdmissionExactHosts(t *testing.T) {
	for _, s := range []string{"100.64.0.0/31", "100.64.0.0/24", "0.0.0.0/0", "fd00::/127", "fd00::/48", "::/0", "::ffff:192.0.2.1/128"} {
		t.Run(s, func(t *testing.T) {
			if ValidateAllowedIPs([]netip.Prefix{netip.MustParsePrefix(s)}) == nil {
				t.Fatal("wide address accepted")
			}
		})
	}
}

func TestAB11AdmissionDefaultDeny(t *testing.T) {
	v, l := candidate()
	got, err := ValidateView(v, l)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Filter.GrantOut4)+len(got.Filter.GrantOut6)+len(got.Filter.GrantIn4)+len(got.Filter.GrantIn6) != 0 {
		t.Fatal("visibility authorized traffic")
	}
	v.Peers[0].MayInitiateEcho = true
	got, err = ValidateView(v, l)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Filter.GrantOut4) != 1 || len(got.Filter.GrantOut6) != 1 || len(got.Filter.GrantIn4) != 0 {
		t.Fatal("wrong directional permission")
	}
	v.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("100.64.0.9/32")
	if got.Peers[0].AllowedIPs[0] == v.Peers[0].AllowedIPs[0] {
		t.Fatal("candidate aliases validated plan")
	}
}

func TestAB04AdmissionRejectsMalformedViews(t *testing.T) {
	cases := map[string]func(*View){
		"peers":         func(v *View) { v.Peers = make([]PeerConfig, 50) },
		"grants":        func(v *View) { v.InboundGrants = make([]InboundGrant, 50) },
		"duplicate-key": func(v *View) { v.Peers[0].NodePublicKey = v.Self.NodePublicKey },
		"overlap":       func(v *View) { v.Peers[0].AllowedIPs = v.Self.Addresses },
		"inactive":      func(v *View) { v.Peers[0].LifecycleState = LifecycleDisabled },
		"grant-address": func(v *View) {
			v.InboundGrants = []InboundGrant{{GrantID: "g", SourceNodeID: v.Peers[0].NodeID, SourceIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")}}}
		},
		"lease-overflow": func(v *View) { v.LeaseExpiresUnixS = v.LeaseIssuedUnixS + (1 << 55) },
		"endpoint-zone":  func(v *View) { v.Peers[0].Endpoints = []netip.AddrPort{netip.MustParseAddrPort("[fe80::1%eth0]:1234")} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v, l := candidate()
			mutate(&v)
			if _, err := ValidateView(v, l); err == nil {
				t.Fatal("malformed view accepted")
			}
		})
	}
}

// ADR-029/068: valid addresses and keys cannot give non-active nodes overlay
// authority, including pending enrollment (AB-01) and expired keys (AB-13).
func TestAB01_AB12_AB13AdmissionRejectsInactiveNodes(t *testing.T) {
	for _, node := range []string{"self", "peer"} {
		t.Run(node, func(t *testing.T) {
			for _, state := range []NodeLifecycleState{LifecycleUnspecified, LifecyclePending, LifecycleExpired, LifecycleDisabled, LifecycleRemoved} {
				v, local := candidate()
				if _, err := ValidateView(v, local); err != nil {
					t.Fatal(err)
				}
				if node == "self" {
					v.Self.LifecycleState = state
				} else {
					v.Peers[0].LifecycleState = state
					v.Peers[0].MayInitiateEcho = true
				}
				plan, err := ValidateView(v, local)
				if !errors.Is(err, ErrInvalidView) || plan != nil {
					t.Fatalf("%s state %d produced an admission plan or wrong error: %v", node, state, err)
				}
			}
		})
	}
}

// ADR-010/029/055: an otherwise valid view cannot cross the authenticated
// recipient boundary or bind a grant to an unknown peer or another IPv6 source.
func TestAB11_AB12_AB15AdmissionRejectsCrossIdentityView(t *testing.T) {
	for name, mutate := range map[string]func(*View){
		"network":      func(v *View) { v.NetworkID = "44444444-4444-4444-8444-444444444444" },
		"recipient":    func(v *View) { v.RecipientNodeID = v.Peers[0].NodeID },
		"self-network": func(v *View) { v.Self.NetworkID = "44444444-4444-4444-8444-444444444444" },
		"self-node":    func(v *View) { v.Self.NodeID = v.Peers[0].NodeID },
		"self-key":     func(v *View) { v.Self.NodePublicKey = [32]byte{3} },
		"grant-peer": func(v *View) {
			v.InboundGrants = []InboundGrant{{GrantID: "grant", SourceNodeID: "44444444-4444-4444-8444-444444444444", SourceIPs: []netip.Prefix{netip.MustParsePrefix("fd00::2/128")}}}
		},
		"grant-ipv6": func(v *View) {
			v.InboundGrants = []InboundGrant{{GrantID: "grant", SourceNodeID: v.Peers[0].NodeID, SourceIPs: []netip.Prefix{netip.MustParsePrefix("fd00::9/128")}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			v, local := candidate()
			if _, err := ValidateView(v, local); err != nil {
				t.Fatal(err)
			}
			mutate(&v)
			plan, err := ValidateView(v, local)
			want := ErrInvalidView
			if name == "grant-peer" || name == "grant-ipv6" {
				want = ErrInvalidGrant
			}
			if !errors.Is(err, want) || plan != nil {
				t.Fatalf("cross-identity view produced an admission plan or wrong error: %v", err)
			}
		})
	}
}

func TestKeyDeadlineDoesNotOverflow(t *testing.T) {
	now := time.Unix(1000, 0)
	if got := ComputeGateTTL(now.Add(time.Hour), now, math.MaxInt64, 1000); got != time.Hour {
		t.Fatalf("far future expiry truncated valid lease: %v", got)
	}
}

func TestAB13_SnapshotKeyCutoffUsesControllerIssueTime(t *testing.T) {
	for _, tc := range []struct {
		name   string
		expiry int64
		want   time.Duration
	}{
		{name: "peer-near-expiry", expiry: 1400, want: 100 * time.Second},
		{name: "peer-already-at-cutoff", expiry: 1300, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, local := candidate()
			v.Peers[0].NodeKeyExpiresUnixS = tc.expiry
			validated, err := ValidateView(v, local)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(500, 0)
			deadline, ok := ComputeSnapshotDeadline(validated, now, 500)
			if tc.want == 0 {
				if ok {
					t.Fatal("slow wall clock revived key at controller cutoff")
				}
				return
			}
			if !ok || deadline.Sub(now) != tc.want {
				t.Fatalf("remaining authority = %v (valid=%v), want %v", deadline.Sub(now), ok, tc.want)
			}
		})
	}
}

func FuzzAdmissionPrefixes(f *testing.F) {
	for _, s := range []string{"100.64.0.2/32", "fd00::2/128", "0.0.0.0/0", "", "::ffff:192.0.2.1/128"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 256 {
			return
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return
		}
		_, _, normalized, err := splitExactHostPrefixes([]netip.Prefix{p})
		if err == nil {
			_, _, normalizedAgain, err := splitExactHostPrefixes(normalized)
			if err != nil || !slices.Equal(normalized, normalizedAgain) {
				t.Fatal("host-prefix normalization is not idempotent")
			}
		}
		v, l := candidate()
		v.Peers[0].AllowedIPs = []netip.Prefix{p}
		got, err := ValidateView(v, l)
		if err == nil && ValidateAllowedIPs(got.Peers[0].AllowedIPs) != nil {
			t.Fatal("invalid plan")
		}
	})
}
