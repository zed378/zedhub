package netmapdigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func goldenFilter() *controlv1.PolicyFilter {
	return &controlv1.PolicyFilter{
		InboundRules: []*controlv1.PolicyRule{
			{PeerNodeId: vecPeerBID, Family: 1, Protocol: 2, DestinationPorts: []*controlv1.PortRange{{FromPort: 80, ToPort: 90}, {FromPort: 443, ToPort: 443}}},
		},
		OutboundRules: []*controlv1.PolicyRule{
			{PeerNodeId: vecPeerBID, Family: 1, Protocol: 1},
			{PeerNodeId: vecPeerBID, Family: 2, Protocol: 1},
			{PeerNodeId: vecPeerCID, Family: 2, Protocol: 3, DestinationPorts: []*controlv1.PortRange{{FromPort: 1, ToPort: 65535}}},
		},
	}
}

func goldenPolicyEnvelope(delta, relay bool) *controlv1.NetmapEnvelope {
	if delta {
		env := withV4Fields(buildGoldenV3Delta(relay))
		env.ProtocolMinor = 2
		env.GetDelta().PolicyFilterUpdate = goldenFilter()
		return env
	}
	env := withV4Fields(buildGoldenV3Snapshot(relay))
	env.ProtocolMinor = 2
	env.GetSnapshot().InboundGrants = nil
	env.GetSnapshot().PolicyFilter = goldenFilter()
	return env
}

func TestPolicyGoldenVectorsADR202(t *testing.T) {
	// Spell out the counts independently of the production encoder.
	var tail []byte
	words := func(values ...uint32) {
		for _, v := range values {
			tail = binary.BigEndian.AppendUint32(tail, v)
		}
	}
	words(1)
	tail = appendVecString(tail, vecPeerBID)
	words(1, 2, 2, 80, 90, 443, 443)
	words(3)
	tail = appendVecString(tail, vecPeerBID)
	words(1, 1, 0)
	tail = appendVecString(tail, vecPeerBID)
	words(2, 1, 0)
	tail = appendVecString(tail, vecPeerCID)
	words(2, 3, 1, 1, 65535)
	check := func(label, domain, baseDomain, vector string, base, got []byte, sum [32]byte) {
		t.Helper()
		if !bytes.HasPrefix(base, []byte(baseDomain)) {
			t.Fatal("unexpected legacy domain")
		}
		want := append([]byte(domain), base[len(baseDomain):]...)
		want = append(want, tail...)
		digest := sha256.Sum256(want)
		if hex.EncodeToString(digest[:]) != vector {
			t.Errorf("%s golden digest = %x", label, digest)
		}
		if !bytes.Equal(got, want) || sum != digest {
			t.Errorf("%s: policy preimage or digest mismatch", label)
		}
	}
	for _, tc := range []struct {
		name         string
		delta, relay bool
		vector       string
	}{
		{"snapshot", false, true, "4a408a5534b8615b083ca1ca5f402f734f51cb9969900dc74813237ab2ccbf63"},
		{"delta", true, false, "9f47f292c6b4197312b9f524fb4b13cae82b063115530bc98fd16630af5fad66"},
	} {
		env := goldenPolicyEnvelope(tc.delta, tc.relay)
		legacy := proto.Clone(env).(*controlv1.NetmapEnvelope)
		if s := legacy.GetSnapshot(); s != nil {
			s.PolicyFilter = nil
			base, err := authorizationPreimageForVersion(s, 2)
			if err != nil {
				t.Fatal(err)
			}
			got, err := authorizationPreimageForVersion(env.GetSnapshot(), 2)
			if err != nil {
				t.Fatal(err)
			}
			sum, err := AuthorizationDigestForVersion(env.GetSnapshot(), 2)
			if err != nil {
				t.Fatal(err)
			}
			check("authorization", "zedhub.netmap.v1/authorization-digest/v2", AuthorizationDigestDomain, "6c2109ce6ea6a86058f92bb546d1e2bcbafbd3cc5495eb7603ddfa20e10f3183", base, got, sum)
		} else {
			legacy.GetDelta().PolicyFilterUpdate = nil
		}
		base, err := envelopePreimageForVersion(legacy, 2)
		if err != nil {
			t.Fatal(err)
		}
		got, err := envelopePreimageForVersion(env, 2)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := EnvelopeDigestForVersion(env, 2)
		if err != nil {
			t.Fatal(err)
		}
		check(tc.name, "zedhub.netmap.v1/envelope-digest/v5", EnvelopeDigestDomainV4, tc.vector, base, got, sum)
	}
}

func TestPolicyDigestSensitivity(t *testing.T) {
	for name, edit := range map[string]func(*controlv1.PolicyFilter){
		"peer":     func(f *controlv1.PolicyFilter) { f.InboundRules[0].PeerNodeId = vecPeerCID },
		"family":   func(f *controlv1.PolicyFilter) { f.InboundRules[0].Family = 2 },
		"protocol": func(f *controlv1.PolicyFilter) { f.InboundRules[0].Protocol = 3 },
		"from":     func(f *controlv1.PolicyFilter) { f.InboundRules[0].DestinationPorts[0].FromPort++ },
		"to":       func(f *controlv1.PolicyFilter) { f.InboundRules[0].DestinationPorts[0].ToPort++ },
		"ranges":   func(f *controlv1.PolicyFilter) { r := f.InboundRules[0]; r.DestinationPorts = r.DestinationPorts[:1] },
		"inbound":  func(f *controlv1.PolicyFilter) { f.InboundRules = nil },
		"outbound": func(f *controlv1.PolicyFilter) { f.OutboundRules[2].DestinationPorts[0].ToPort-- },
		"direction": func(f *controlv1.PolicyFilter) {
			f.OutboundRules = slices.Insert(f.OutboundRules, 1, f.InboundRules[0])
			f.InboundRules = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := goldenPolicyEnvelope(false, false)
			delta := goldenPolicyEnvelope(true, true)
			digests := func() [3][32]byte {
				a, err := AuthorizationDigestForVersion(env.GetSnapshot(), 2)
				if err != nil {
					t.Fatal(err)
				}
				e, err := EnvelopeDigestForVersion(env, 2)
				if err != nil {
					t.Fatal(err)
				}
				d, err := EnvelopeDigestForVersion(delta, 2)
				if err != nil {
					t.Fatal(err)
				}
				return [3][32]byte{a, e, d}
			}
			before := digests()
			edit(env.GetSnapshot().PolicyFilter)
			edit(delta.GetDelta().PolicyFilterUpdate)
			for i, d := range digests() {
				if d == before[i] {
					t.Errorf("digest %d ignored change", i)
				}
			}
		})
	}
}

func TestPolicyDigestDirectionBoundary(t *testing.T) {
	env := buildGoldenSnapshot()
	env.ProtocolMinor = 2
	s := env.GetSnapshot()
	s.InboundGrants = nil
	s.Peers[0].MayInitiateEcho = false
	f := goldenFilter()
	f.OutboundRules = nil
	s.PolicyFilter = f
	a, err := AuthorizationDigestForVersion(s, 2)
	if err != nil {
		t.Fatal(err)
	}
	e, err := EnvelopeDigestForVersion(env, 2)
	if err != nil {
		t.Fatal(err)
	}
	// The flattened rule list is identical. Only the direction counts change.
	f.OutboundRules, f.InboundRules = f.InboundRules, nil
	if got, err := AuthorizationDigestForVersion(s, 2); err != nil || got == a {
		t.Fatalf("authorization direction: %v", err)
	}
	if got, err := EnvelopeDigestForVersion(env, 2); err != nil || got == e {
		t.Fatalf("envelope direction: %v", err)
	}
}

func TestPolicyDigestPathExclusionsADR171(t *testing.T) {
	env := goldenPolicyEnvelope(false, true)
	s := env.GetSnapshot()
	a, err := AuthorizationDigestForVersion(s, 2)
	if err != nil {
		t.Fatal(err)
	}
	e, err := EnvelopeDigestForVersion(env, 2)
	if err != nil {
		t.Fatal(err)
	}
	s.RelayMap = nil
	for _, p := range s.Peers {
		p.Endpoints = nil
		p.Candidates = nil
		p.HomeRelayId = ""
		p.DiscoPublicKey = nil
	}
	if got, err := AuthorizationDigestForVersion(s, 2); err != nil || got != a {
		t.Fatalf("paths changed authorization: %v", err)
	}
	if got, err := EnvelopeDigestForVersion(env, 2); err != nil || got == e {
		t.Fatalf("paths missing from envelope: %v", err)
	}
}

func TestPolicyDigestPresenceAndVersion(t *testing.T) {
	env := buildGoldenSnapshot()
	s := env.GetSnapshot()
	base, err := authorizationPreimage(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, minor := range []uint32{0, 1, 2} {
		got, err := authorizationPreimageForVersion(s, minor)
		if err != nil || !bytes.Equal(base, got) {
			t.Fatalf("minor %d changed v1: %v", minor, err)
		}
	}
	env.ProtocolMinor = 2
	s.Peers = nil
	s.InboundGrants = nil
	base, err = authorizationPreimage(s)
	if err != nil {
		t.Fatal(err)
	}
	s.PolicyFilter = &controlv1.PolicyFilter{}
	got, err := authorizationPreimageForVersion(s, 2)
	if err != nil || bytes.Equal(base, got) || !bytes.HasSuffix(got, make([]byte, 8)) {
		t.Fatalf("empty policy: %v", err)
	}
	delta := goldenPolicyEnvelope(true, false)
	delta.GetDelta().PolicyFilterUpdate = &controlv1.PolicyFilter{}
	for _, e := range []*controlv1.NetmapEnvelope{env, delta} {
		pre, err := envelopePreimageForVersion(e, 2)
		if err != nil || !bytes.HasPrefix(pre, []byte("zedhub.netmap.v1/envelope-digest/v5")) {
			t.Fatalf("empty filter envelope: %v", err)
		}
		for _, m := range []uint32{0, 1} {
			e.ProtocolMinor = m
			if _, err := EnvelopeDigestForVersion(e, m); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("old envelope: %v", err)
			}
			if _, err := AuthorizationDigestForVersion(s, m); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("old snapshot: %v", err)
			}
		}
	}
	bad := goldenPolicyEnvelope(false, true)
	bad.GetSnapshot().PolicyFilter.InboundRules[0].DestinationPorts[0].FromPort = 0
	if _, err := AuthorizationDigestForVersion(bad.GetSnapshot(), 2); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid filter: %v", err)
	}
	if _, err := EnvelopeDigestForVersion(bad, 2); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid envelope: %v", err)
	}
}
