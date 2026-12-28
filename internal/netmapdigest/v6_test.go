package netmapdigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func goldenDNS() *controlv1.DnsConfig {
	return &controlv1.DnsConfig{
		BaseDomain: "zedhub.internal", NetworkName: "office", OverlayPrefixes: []string{"100.64.0.0/16", "fd12:3456:789a::/48"},
		SplitRoutes: []*controlv1.SplitDnsRoute{{Domain: "corp.example", Servers: []string{"10.0.0.2:53", "10.0.0.1:53"}}},
	}
}

func goldenDNSEnvelope(delta bool) *controlv1.NetmapEnvelope {
	env := goldenPolicyEnvelope(delta, true)
	env.ProtocolMinor = 4
	if delta {
		env.GetDelta().DnsConfigUpdate = goldenDNS()
		return env
	}
	s := env.GetSnapshot()
	s.Self.NodeName, s.DnsConfig = "web", goldenDNS()
	for _, p := range s.Peers {
		if p.NodeId == vecPeerBID {
			p.NodeName = "db"
		}
	}
	return env
}

func TestDNSGoldenVectorsADR209(t *testing.T) {
	for _, tc := range []struct {
		name   string
		delta  bool
		vector string
	}{
		{"snapshot", false, "5c1112bb1b214955e486829725567d5a3d81a4e74f808ed051d85b919765ff2b"},
		{"delta", true, "0da4f7f9bcff2ce84edfd99395cc554c427d0878f6e3a7c56136015361a046fc"},
	} {
		env := goldenDNSEnvelope(tc.delta)
		// The older encoding with the old filter, then the new parts, spelled out here.
		old := proto.Clone(env).(*controlv1.NetmapEnvelope)
		names := []string{""}
		if s := old.GetSnapshot(); s != nil {
			names = []string{"web"}
			sorted, _, err := sortAndValidatePeers(s.Peers, 4)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range sorted {
				names = append(names, p.NodeName)
				p.NodeName = ""
			}
			s.Self.NodeName, s.DnsConfig = "", nil
		} else {
			for range old.GetDelta().UpsertPeers {
				names = append(names, "")
			}
			old.GetDelta().DnsConfigUpdate = nil
		}
		noFilter := proto.Clone(old).(*controlv1.NetmapEnvelope)
		if s := noFilter.GetSnapshot(); s != nil {
			s.PolicyFilter = nil
		} else {
			noFilter.GetDelta().PolicyFilterUpdate = nil
		}
		v5, err := envelopePreimageForVersion(old, 4)
		if err != nil {
			t.Fatal(err)
		}
		v4, err := envelopePreimageForVersion(noFilter, 4)
		if err != nil {
			t.Fatal(err)
		}
		head := len("zedhub.netmap.v1/envelope-digest/v5")
		want := append([]byte("zedhub.netmap.v1/envelope-digest/v6"), v4[head:]...)
		want = append(append(want, 1), v5[len(v4):]...)
		for _, n := range names {
			want = appendVecString(want, n)
		}
		want = append(want, 1)
		want = appendVecString(appendVecString(want, "zedhub.internal"), "office")
		want = binary.BigEndian.AppendUint32(want, 2)
		want = appendVecString(appendVecString(want, "100.64.0.0/16"), "fd12:3456:789a::/48")
		want = appendVecString(binary.BigEndian.AppendUint32(want, 1), "corp.example")
		want = appendVecString(appendVecString(binary.BigEndian.AppendUint32(want, 2), "10.0.0.2:53"), "10.0.0.1:53")

		got, err := envelopePreimageForVersion(env, 4)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: preimage mismatch", tc.name)
		}
		if sum := sha256.Sum256(want); hex.EncodeToString(sum[:]) != tc.vector {
			t.Errorf("%s golden digest = %x", tc.name, sum)
		}
		if _, err := envelopePreimageForVersion(env, 3); err == nil {
			t.Errorf("%s: accepted DNS fields on 1.3", tc.name)
		}
	}
}

// Every name and setting changes the envelope digest and none the authorization
// digest: names give no access (ADR-209).
func TestDNSDigestSensitivity(t *testing.T) {
	base := goldenDNSEnvelope(false)
	envelope, err := EnvelopeDigestForVersion(base, 4)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := AuthorizationDigestForVersion(base.GetSnapshot(), 4)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*controlv1.NetmapSnapshot){
		"self name":     func(s *controlv1.NetmapSnapshot) { s.Self.NodeName = "web2" },
		"peer name":     func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodeName += "x" },
		"no peer names": func(s *controlv1.NetmapSnapshot) { s.Peers[0].NodeName, s.Peers[1].NodeName = "", "" },
		"names swapped": func(s *controlv1.NetmapSnapshot) {
			s.Peers[0].NodeName, s.Peers[1].NodeName = s.Peers[1].NodeName, s.Peers[0].NodeName
		},
		"DNS off":      func(s *controlv1.NetmapSnapshot) { s.DnsConfig = nil },
		"base domain":  func(s *controlv1.NetmapSnapshot) { s.DnsConfig.BaseDomain = "vpn.example" },
		"network name": func(s *controlv1.NetmapSnapshot) { s.DnsConfig.NetworkName = "home" },
		"prefix":       func(s *controlv1.NetmapSnapshot) { s.DnsConfig.OverlayPrefixes[0] = "100.65.0.0/16" },
		"no routes":    func(s *controlv1.NetmapSnapshot) { s.DnsConfig.SplitRoutes = nil },
		"route domain": func(s *controlv1.NetmapSnapshot) { s.DnsConfig.SplitRoutes[0].Domain = "corp2.example" },
		"server order": func(s *controlv1.NetmapSnapshot) {
			r := s.DnsConfig.SplitRoutes[0].Servers
			r[0], r[1] = r[1], r[0]
		},
	} {
		env := proto.Clone(base).(*controlv1.NetmapEnvelope)
		change(env.GetSnapshot())
		if got, err := EnvelopeDigestForVersion(env, 4); err != nil || got == envelope {
			t.Errorf("%s: the envelope digest did not change (%v)", name, err)
		}
		if got, err := AuthorizationDigestForVersion(env.GetSnapshot(), 4); err != nil || got != authorization {
			t.Errorf("%s: the authorization digest changed (%v)", name, err)
		}
	}
}
