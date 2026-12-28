package netmapdigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func goldenRoutedEnvelope(delta bool) *controlv1.NetmapEnvelope {
	env := goldenDNSEnvelope(delta)
	env.ProtocolMinor = 5
	peers, filter := env.GetSnapshot().GetPeers(), env.GetSnapshot().GetPolicyFilter()
	if delta {
		peers, filter = env.GetDelta().GetUpsertPeers(), env.GetDelta().GetPolicyFilterUpdate()
	}
	for _, p := range peers {
		if p.NodeId == vecPeerBID {
			p.Routes = []string{"192.0.2.0/24"}
		}
	}
	filter.OutboundRouteRules = []*controlv1.RouteRule{{
		PeerNodeId: vecPeerBID, DestinationPrefix: "192.0.2.0/25", Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_TCP,
		DestinationPorts: []*controlv1.PortRange{{FromPort: 22, ToPort: 23}},
	}}
	return env
}

// appendGoldenRoutes spells the new part out.
func appendGoldenRoutes(dst []byte, sorted []*controlv1.PeerView) []byte {
	for _, p := range sorted {
		if p.NodeId == vecPeerBID {
			dst = appendVecString(binary.BigEndian.AppendUint32(dst, 1), "192.0.2.0/24")
		} else {
			dst = binary.BigEndian.AppendUint32(dst, 0)
		}
	}
	dst = binary.BigEndian.AppendUint32(dst, 0)
	dst = appendVecString(appendVecString(binary.BigEndian.AppendUint32(dst, 1), vecPeerBID), "192.0.2.0/25")
	for _, n := range []uint32{uint32(controlv1.RuleProtocol_RULE_PROTOCOL_TCP), 1, 22, 23} {
		dst = binary.BigEndian.AppendUint32(dst, n)
	}
	return dst
}

func withoutRoutes(env *controlv1.NetmapEnvelope) *controlv1.NetmapEnvelope {
	old := proto.Clone(env).(*controlv1.NetmapEnvelope)
	for _, p := range append(slices.Clone(old.GetSnapshot().GetPeers()), old.GetDelta().GetUpsertPeers()...) {
		p.Routes = nil
	}
	if f := old.GetSnapshot().GetPolicyFilter(); f != nil {
		f.OutboundRouteRules = nil
	}
	if f := old.GetDelta().GetPolicyFilterUpdate(); f != nil {
		f.OutboundRouteRules = nil
	}
	return old
}

func TestRouteGoldenVectorsADR214(t *testing.T) {
	for _, tc := range []struct {
		name   string
		delta  bool
		vector string
	}{
		{"snapshot", false, "460bfb15f07e7a434801cf0419d6f14eba88d4621fc962d2187fc67f717990b3"},
		{"delta", true, "41635479a001bcaf7ee87102d1a1fd16d57c0d428f0684c442f89a77b8be8a1c"},
	} {
		env := goldenRoutedEnvelope(tc.delta)
		v6, err := envelopePreimageForVersion(withoutRoutes(env), 5)
		if err != nil {
			t.Fatal(err)
		}
		head := len(EnvelopeDigestDomainV6)
		if string(v6[:head]) != EnvelopeDigestDomainV6 {
			t.Fatalf("%s: a view without routes changed its domain", tc.name)
		}
		peers := env.GetSnapshot().GetPeers()
		if tc.delta {
			peers = env.GetDelta().GetUpsertPeers()
		}
		sorted, _, err := sortAndValidatePeers(peers, 5)
		if err != nil {
			t.Fatal(err)
		}
		want := appendGoldenRoutes(append([]byte("zedhub.netmap.v1/envelope-digest/v7"), v6[head:]...), sorted)
		got, err := envelopePreimageForVersion(env, 5)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: preimage mismatch", tc.name)
		}
		if sum := sha256.Sum256(want); hex.EncodeToString(sum[:]) != tc.vector {
			t.Errorf("%s golden digest = %x", tc.name, sum)
		}
		if _, err := envelopePreimageForVersion(env, 4); err == nil {
			t.Errorf("%s: accepted routes on 1.4", tc.name)
		}
	}
	snap := goldenRoutedEnvelope(false).GetSnapshot()
	v2, err := authorizationPreimageForVersion(withoutRoutes(goldenRoutedEnvelope(false)).GetSnapshot(), 5)
	if err != nil {
		t.Fatal(err)
	}
	sorted, _, err := sortAndValidatePeers(snap.Peers, 5)
	if err != nil {
		t.Fatal(err)
	}
	want := appendGoldenRoutes(append([]byte("zedhub.netmap.v1/authorization-digest/v3"), v2[len(AuthorizationDigestDomainV2):]...), sorted)
	if got, err := authorizationPreimageForVersion(snap, 5); err != nil || !bytes.Equal(got, want) {
		t.Errorf("authorization preimage mismatch: %v", err)
	}
	if sum := sha256.Sum256(want); hex.EncodeToString(sum[:]) != "ec00981cb90cf486b9eeda36874d5bbbfaa77419bfaa00741b38d52a581c41cf" {
		t.Errorf("authorization golden digest = %x", sum)
	}
}

// Every route and rule changes both digests, because each gives access.
func TestAB18_RouteDigestSensitivity(t *testing.T) {
	digests := func(env *controlv1.NetmapEnvelope) [2][32]byte {
		e, err := EnvelopeDigestForVersion(env, 5)
		if err != nil {
			t.Fatal(err)
		}
		a, err := AuthorizationDigestForVersion(env.GetSnapshot(), 5)
		if err != nil {
			t.Fatal(err)
		}
		return [2][32]byte{e, a}
	}
	base := digests(goldenRoutedEnvelope(false))
	seen := map[[2][32]byte]string{base: "base"}
	for name, change := range map[string]func(p *controlv1.PeerView, f *controlv1.PolicyFilter){
		"route": func(p *controlv1.PeerView, _ *controlv1.PolicyFilter) { p.Routes[0] = "192.0.2.0/25" },
		"destination": func(_ *controlv1.PeerView, f *controlv1.PolicyFilter) {
			f.OutboundRouteRules[0].DestinationPrefix = "192.0.2.0/26"
		},
		"port": func(_ *controlv1.PeerView, f *controlv1.PolicyFilter) {
			f.OutboundRouteRules[0].DestinationPorts[0].ToPort = 24
		},
		"protocol": func(_ *controlv1.PeerView, f *controlv1.PolicyFilter) {
			f.OutboundRouteRules[0].Protocol = controlv1.RuleProtocol_RULE_PROTOCOL_UDP
		},
		"more inbound": func(_ *controlv1.PeerView, f *controlv1.PolicyFilter) {
			f.InboundRouteRules = append(f.InboundRouteRules, proto.Clone(f.OutboundRouteRules[0]).(*controlv1.RouteRule))
		},
	} {
		env := goldenRoutedEnvelope(false)
		for _, p := range env.GetSnapshot().Peers {
			if p.NodeId == vecPeerBID {
				change(p, env.GetSnapshot().PolicyFilter)
			}
		}
		got := digests(env)
		if other, dup := seen[got]; dup || got[0] == base[0] || got[1] == base[1] {
			t.Errorf("%s has a digest of %s", name, other)
		}
		seen[got] = name
	}
}
