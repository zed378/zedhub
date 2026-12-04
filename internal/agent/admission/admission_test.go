package admission

import (
	"math"
	"net/netip"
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
		v, l := candidate()
		v.Peers[0].AllowedIPs = []netip.Prefix{p}
		got, err := ValidateView(v, l)
		if err == nil && ValidateAllowedIPs(got.Peers[0].AllowedIPs) != nil {
			t.Fatal("invalid plan")
		}
	})
}
