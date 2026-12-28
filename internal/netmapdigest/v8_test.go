package netmapdigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func addExit(env *controlv1.NetmapEnvelope) *controlv1.NetmapEnvelope {
	env.ProtocolMinor = 6
	f := env.GetSnapshot().GetPolicyFilter()
	if f == nil {
		f = env.GetDelta().GetPolicyFilterUpdate()
	}
	f.OutboundExitRules = []*controlv1.PolicyRule{{
		PeerNodeId: vecPeerBID, Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV6, Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_TCP,
		DestinationPorts: []*controlv1.PortRange{{FromPort: 443, ToPort: 444}},
	}}
	return env
}

// appendGoldenExit spells the new part out: no inbound rule, one outbound rule.
func appendGoldenExit(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, 0)
	dst = appendVecString(binary.BigEndian.AppendUint32(dst, 1), vecPeerBID)
	for _, n := range []uint32{uint32(controlv1.AddressFamily_ADDRESS_FAMILY_IPV6), uint32(controlv1.RuleProtocol_RULE_PROTOCOL_TCP), 1, 443, 444} {
		dst = binary.BigEndian.AppendUint32(dst, n)
	}
	return dst
}

func TestExitGoldenVectorsADR216(t *testing.T) {
	for _, tc := range []struct {
		name   string
		delta  bool
		vector string
	}{
		{"snapshot", false, "29c0b105a4a4239b743ba2f2e7944b1093e32708d0f6c49cebba9b6b677744ce"},
		{"delta", true, "9aacf5f9f9138b26e024405834199023daa8f53141ccf0dc48fe4a30e94001a2"},
	} {
		old := goldenRoutedEnvelope(tc.delta)
		old.ProtocolMinor = 6
		v7, err := envelopePreimageForVersion(old, 6)
		if err != nil {
			t.Fatal(err)
		}
		head := len(EnvelopeDigestDomainV7)
		if string(v7[:head]) != EnvelopeDigestDomainV7 {
			t.Fatalf("%s: a view without exits changed its domain", tc.name)
		}
		env := addExit(goldenRoutedEnvelope(tc.delta))
		want := appendGoldenExit(append([]byte("zedhub.netmap.v1/envelope-digest/v8"), v7[head:]...))
		if got, err := envelopePreimageForVersion(env, 6); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: preimage mismatch: %v", tc.name, err)
		}
		if sum := sha256.Sum256(want); hex.EncodeToString(sum[:]) != tc.vector {
			t.Errorf("%s golden digest = %x", tc.name, sum)
		}
		env.ProtocolMinor = 5
		if _, err := envelopePreimageForVersion(env, 5); err == nil {
			t.Errorf("%s: accepted exits on 1.5", tc.name)
		}
	}
	v3, err := authorizationPreimageForVersion(goldenRoutedEnvelope(false).GetSnapshot(), 6)
	if err != nil {
		t.Fatal(err)
	}
	want := appendGoldenExit(append([]byte("zedhub.netmap.v1/authorization-digest/v4"), v3[len(AuthorizationDigestDomainV3):]...))
	snap := addExit(goldenRoutedEnvelope(false)).GetSnapshot()
	if got, err := authorizationPreimageForVersion(snap, 6); err != nil || !bytes.Equal(got, want) {
		t.Errorf("authorization preimage mismatch: %v", err)
	}
	if sum := sha256.Sum256(want); hex.EncodeToString(sum[:]) != "e58254cde5619e42fe7bd84760b4f20a3c88e62b0b2ab02211ee455db29d09bd" {
		t.Errorf("authorization golden digest = %x", sum)
	}
	if _, err := authorizationPreimageForVersion(snap, 5); err == nil {
		t.Error("authorization digest accepted exits on 1.5")
	}
}

// Every exit rule changes both digests, with and without subnet routes.
func TestAB19_ExitDigestSensitivity(t *testing.T) {
	seen := map[[32]byte]string{}
	for _, routed := range []bool{true, false} {
		for name, change := range map[string]func(f *controlv1.PolicyFilter){
			"base": func(*controlv1.PolicyFilter) {},
			"family": func(f *controlv1.PolicyFilter) {
				f.OutboundExitRules[0].Family = controlv1.AddressFamily_ADDRESS_FAMILY_IPV4
			},
			"port":  func(f *controlv1.PolicyFilter) { f.OutboundExitRules[0].DestinationPorts[0].ToPort = 445 },
			"swap":  func(f *controlv1.PolicyFilter) { f.InboundExitRules, f.OutboundExitRules = f.OutboundExitRules, nil },
			"none":  func(f *controlv1.PolicyFilter) { f.OutboundExitRules = nil },
			"twice": func(f *controlv1.PolicyFilter) { f.InboundExitRules = f.OutboundExitRules },
		} {
			env := addExit(goldenRoutedEnvelope(false))
			if !routed {
				env = withoutRoutes(env)
			}
			change(env.GetSnapshot().PolicyFilter)
			e, err := EnvelopeDigestForVersion(env, 6)
			if err != nil {
				t.Fatal(err)
			}
			a, err := AuthorizationDigestForVersion(env.GetSnapshot(), 6)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range [][32]byte{e, a} {
				if other, dup := seen[d]; dup {
					t.Errorf("%s (routes %v) has a digest of %s", name, routed, other)
				}
				seen[d] = name
			}
		}
	}
}
