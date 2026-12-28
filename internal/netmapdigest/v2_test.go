package netmapdigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	vecRelay1ID = "77777777-7777-4777-8777-777777777777"
	vecRelay2ID = "88888888-8888-4888-8888-888888888888"
)

func buildGoldenRelayMap() *controlv1.RelayMap {
	return &controlv1.RelayMap{
		Revision: 3,
		Relays: []*controlv1.RelayEntry{
			{
				RelayId:       vecRelay1ID,
				Hostname:      "relay-1.zhlab.test",
				TlsServerName: "relay-1.zhlab.test",
				TcpPort:       443,
				UdpRelayPort:  0,
				UdpStunPort:   3478,
				Addresses:     []string{"2001:db8::10", "198.51.100.10"},
			},
		},
	}
}

func appendExpectedRelayMap(dst []byte, rm *controlv1.RelayMap) []byte {
	dst = binary.BigEndian.AppendUint64(dst, rm.GetRevision())
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(rm.GetRelays())))
	for _, r := range rm.GetRelays() {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(r.GetRelayId())))
		dst = append(dst, r.GetRelayId()...)
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(r.GetHostname())))
		dst = append(dst, r.GetHostname()...)
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(r.GetTlsServerName())))
		dst = append(dst, r.GetTlsServerName()...)
		dst = binary.BigEndian.AppendUint32(dst, r.GetTcpPort())
		dst = binary.BigEndian.AppendUint32(dst, r.GetUdpRelayPort())
		dst = binary.BigEndian.AppendUint32(dst, r.GetUdpStunPort())
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(r.GetAddresses())))
		for _, a := range r.GetAddresses() {
			dst = binary.BigEndian.AppendUint32(dst, uint32(len(a)))
			dst = append(dst, a...)
		}
	}
	return dst
}

func TestV2NoRelayMapMatchesV1GoldenVectors(t *testing.T) {
	env := buildGoldenSnapshot()

	auth1, err := AuthorizationDigest(env.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	auth11, err := AuthorizationDigestForVersion(env.GetSnapshot(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if auth1 != auth11 {
		t.Fatalf("minor 1 snapshot without relay_map changed AuthorizationDigest")
	}

	env1, err := EnvelopeDigest(env)
	if err != nil {
		t.Fatal(err)
	}
	env11, err := EnvelopeDigestForVersion(env, 1)
	if err != nil {
		t.Fatal(err)
	}
	if env1 != env11 {
		t.Fatalf("minor 1 snapshot without relay_map changed EnvelopeDigest")
	}

	deltaEnv := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       vecNetworkID,
		RecipientNodeId: vecSelfID,
		HistoryEpoch:    7,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  6,
		GeneratedUnixNs: 1770000010000000000,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RemovePeerIds: []string{vecPeerBID},
				FilterUpdate:  &controlv1.InboundFilterUpdate{ReplaceAll: true},
			},
		},
	}
	d1, err := EnvelopeDigest(deltaEnv)
	if err != nil {
		t.Fatal(err)
	}
	d11, err := EnvelopeDigestForVersion(deltaEnv, 1)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d11 {
		t.Fatalf("minor 1 delta without relay_map_update changed EnvelopeDigest")
	}
}

func TestV2GoldenVectors_ADR167(t *testing.T) {
	if !strings.HasSuffix(EnvelopeDigestDomainV2, "/v2") {
		t.Fatal("v2 domain must end in /v2")
	}

	env := buildGoldenSnapshot()
	env.ProtocolMinor = 1
	rm := buildGoldenRelayMap()
	env.GetSnapshot().RelayMap = rm

	// Independently build canonical sorted relay map bytes for comparison.
	rmSorted := proto.Clone(rm).(*controlv1.RelayMap)
	rmSorted.Relays[0].Addresses = []string{"198.51.100.10", "2001:db8::10"}

	// ADR-171: the relay map leaves the authorization preimage unchanged.
	baseAuthPre, err := authorizationPreimage(buildGoldenSnapshot().GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	gotAuthPre, err := authorizationPreimageForVersion(env.GetSnapshot(), 1)
	if err != nil {
		t.Fatalf("authorizationPreimageForVersion(1): %v", err)
	}
	if !bytes.Equal(gotAuthPre, baseAuthPre) {
		t.Fatal("relay_map changed the authorization preimage")
	}

	// EnvelopeDigest v2 snapshot vector.
	baseEnv := buildGoldenSnapshot()
	baseEnv.ProtocolMinor = 1
	baseEnvPre, err := envelopePreimage(baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	wantEnvPre := append([]byte(EnvelopeDigestDomainV2), baseEnvPre[len(EnvelopeDigestDomain):]...)
	wantEnvPre = appendExpectedRelayMap(wantEnvPre, rmSorted)
	wantEnvSum := sha256.Sum256(wantEnvPre)

	gotEnvPre, err := envelopePreimageForVersion(env, 1)
	if err != nil {
		t.Fatalf("envelopePreimageForVersion(1, snapshot): %v", err)
	}
	if !bytes.Equal(gotEnvPre, wantEnvPre) {
		t.Fatalf("env snapshot v2 preimage mismatch: got len %d, want len %d", len(gotEnvPre), len(wantEnvPre))
	}
	gotEnv, err := EnvelopeDigestForVersion(env, 1)
	if err != nil {
		t.Fatalf("EnvelopeDigestForVersion(1, snapshot): %v", err)
	}
	if gotEnv != wantEnvSum {
		t.Fatalf("env snapshot v2 digest = %s, want %s", hex.EncodeToString(gotEnv[:]), hex.EncodeToString(wantEnvSum[:]))
	}
	if len(gotEnvPre) != 785 {
		t.Fatalf("env snapshot v2 preimage len = %d, want 785", len(gotEnvPre))
	}
	if string(gotEnvPre[:len(EnvelopeDigestDomainV2)]) != EnvelopeDigestDomainV2 {
		t.Fatalf("env snapshot v2 domain mismatch: %q", gotEnvPre[:len(EnvelopeDigestDomainV2)])
	}
	const wantEnvV2Hex = "4c23101961e3066bd5cbbee2aa216edcb4f0c6711ba68b453abe0a215996c926"
	if got := hex.EncodeToString(gotEnv[:]); got != wantEnvV2Hex {
		t.Fatalf("env snapshot v2 digest = %s, want %s", got, wantEnvV2Hex)
	}

	// EnvelopeDigest v2 delta vector.
	baseDelta := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   1,
		NetworkId:       vecNetworkID,
		RecipientNodeId: vecSelfID,
		HistoryEpoch:    7,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  6,
		GeneratedUnixNs: 1770000010000000000,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RemovePeerIds: []string{vecPeerBID},
				FilterUpdate:  &controlv1.InboundFilterUpdate{ReplaceAll: true},
			},
		},
	}
	baseDeltaPre, err := envelopePreimage(baseDelta)
	if err != nil {
		t.Fatal(err)
	}
	wantDeltaPre := append([]byte(EnvelopeDigestDomainV2), baseDeltaPre[len(EnvelopeDigestDomain):]...)
	wantDeltaPre = appendExpectedRelayMap(wantDeltaPre, rmSorted)
	wantDeltaSum := sha256.Sum256(wantDeltaPre)

	deltaWithRM := proto.Clone(baseDelta).(*controlv1.NetmapEnvelope)
	deltaWithRM.GetDelta().RelayMapUpdate = proto.Clone(rm).(*controlv1.RelayMap)
	gotDeltaPre, err := envelopePreimageForVersion(deltaWithRM, 1)
	if err != nil {
		t.Fatalf("envelopePreimageForVersion(1, delta): %v", err)
	}
	if !bytes.Equal(gotDeltaPre, wantDeltaPre) {
		t.Fatalf("env delta v2 preimage mismatch: got len %d, want len %d", len(gotDeltaPre), len(wantDeltaPre))
	}
	gotDelta, err := EnvelopeDigestForVersion(deltaWithRM, 1)
	if err != nil {
		t.Fatalf("EnvelopeDigestForVersion(1, delta): %v", err)
	}
	if gotDelta != wantDeltaSum {
		t.Fatalf("env delta v2 digest = %s, want %s", hex.EncodeToString(gotDelta[:]), hex.EncodeToString(wantDeltaSum[:]))
	}
	if len(gotDeltaPre) != 380 {
		t.Fatalf("env delta v2 preimage len = %d, want 380", len(gotDeltaPre))
	}
	if string(gotDeltaPre[:len(EnvelopeDigestDomainV2)]) != EnvelopeDigestDomainV2 {
		t.Fatalf("env delta v2 domain mismatch: %q", gotDeltaPre[:len(EnvelopeDigestDomainV2)])
	}
	const wantDeltaV2Hex = "f95fc693aff6bf45c3a1b4bcf73add7203113c1f0cc87970c76071362ea7cc90"
	if got := hex.EncodeToString(gotDelta[:]); got != wantDeltaV2Hex {
		t.Fatalf("env delta v2 digest = %s, want %s", got, wantDeltaV2Hex)
	}
}

func TestV2RelayMapChangesOnlyTheEnvelopeDigest(t *testing.T) {
	rm1 := buildGoldenRelayMap()
	rm2 := &controlv1.RelayMap{
		Revision: 4,
		Relays: []*controlv1.RelayEntry{
			{
				RelayId:       vecRelay1ID,
				Hostname:      "relay-1.zhlab.test",
				TlsServerName: "relay-1.zhlab.test",
				TcpPort:       443,
				UdpStunPort:   3478,
				Addresses:     []string{"198.51.100.10", "2001:db8::10"},
			},
			{
				RelayId:       vecRelay2ID,
				Hostname:      "relay-2.zhlab.test",
				TlsServerName: "relay-2.zhlab.test",
				TcpPort:       8443,
				UdpStunPort:   0,
			},
		},
	}

	// Envelope digest of a 1.1 snapshot that carries rm.
	envDigest := func(rm *controlv1.RelayMap) [32]byte {
		t.Helper()
		env := buildGoldenSnapshot()
		env.ProtocolMinor = 1
		env.GetSnapshot().RelayMap = rm
		before := proto.Clone(env)
		d, err := EnvelopeDigestForVersion(env, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(env, before) {
			t.Fatal("EnvelopeDigestForVersion mutated the caller's message")
		}
		return d
	}
	wantAuth, err := AuthorizationDigest(buildGoldenSnapshot().GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}

	// Address order has no meaning.
	reordered := proto.Clone(rm1).(*controlv1.RelayMap)
	reordered.Relays[0].Addresses = []string{"198.51.100.10", "2001:db8::10"}
	if envDigest(rm1) != envDigest(reordered) {
		t.Fatal("relay address order altered digest")
	}
	if envDigest(nil) == envDigest(&controlv1.RelayMap{Revision: 1}) {
		t.Fatal("nil relay_map and empty relay_map collided")
	}

	// Every field mutation changes the envelope digest and never the
	// authorization digest (ADR-171).
	baseDigest := envDigest(rm1)
	for _, tc := range []struct {
		name   string
		mutate func(*controlv1.RelayMap)
	}{
		{"revision", func(m *controlv1.RelayMap) { m.Revision++ }},
		{"relay_id", func(m *controlv1.RelayMap) { m.Relays[0].RelayId = vecRelay2ID }},
		{"hostname", func(m *controlv1.RelayMap) { m.Relays[0].Hostname = "relay-2.zhlab.test" }},
		{"tls_server_name", func(m *controlv1.RelayMap) { m.Relays[0].TlsServerName = "alt.zhlab.test" }},
		{"tcp_port", func(m *controlv1.RelayMap) { m.Relays[0].TcpPort = 8443 }},
		{"udp_stun_port", func(m *controlv1.RelayMap) { m.Relays[0].UdpStunPort = 0 }},
		{"addresses", func(m *controlv1.RelayMap) { m.Relays[0].Addresses = []string{"198.51.100.11", "2001:db8::10"} }},
		{"add_relay", func(m *controlv1.RelayMap) { m.Relays = rm2.Relays }},
	} {
		m := proto.Clone(rm1).(*controlv1.RelayMap)
		tc.mutate(m)
		if envDigest(m) == baseDigest {
			t.Fatalf("%s mutation did not alter the envelope digest", tc.name)
		}
		s := buildGoldenSnapshot().GetSnapshot()
		s.RelayMap = m
		got, err := AuthorizationDigestForVersion(s, 1)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != wantAuth {
			t.Fatalf("%s mutation altered the authorization digest", tc.name)
		}
	}

	// Injectivity across adjacent length-prefixed host/tls_server_name fields.
	injA := &controlv1.RelayMap{Revision: 1, Relays: []*controlv1.RelayEntry{{RelayId: vecRelay1ID, Hostname: "a.test", TlsServerName: "bc.test", TcpPort: 443}}}
	injB := &controlv1.RelayMap{Revision: 1, Relays: []*controlv1.RelayEntry{{RelayId: vecRelay1ID, Hostname: "ab.test", TlsServerName: "c.test", TcpPort: 443}}}
	if envDigest(injA) == envDigest(injB) {
		t.Fatal("adjacent variable fields collided")
	}
}

func TestV2RejectsRelayMapOn10AndInvalidMinorsAndInputs(t *testing.T) {
	rm := buildGoldenRelayMap()
	snap := buildGoldenSnapshot().GetSnapshot()
	snap.RelayMap = rm
	env := buildGoldenSnapshot()
	env.GetSnapshot().RelayMap = rm
	deltaEnv := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, ProtocolMinor: 0,
		NetworkId: vecNetworkID, RecipientNodeId: vecSelfID,
		HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 2,
		Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{RelayMapUpdate: rm}},
	}

	if _, err := AuthorizationDigest(snap); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.0 AuthorizationDigest accepted relay_map: %v", err)
	}
	if _, err := AuthorizationDigestForVersion(snap, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("minor 0 AuthorizationDigestForVersion accepted relay_map: %v", err)
	}
	if _, err := EnvelopeDigest(env); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.0 EnvelopeDigest(snapshot) accepted relay_map: %v", err)
	}
	if _, err := EnvelopeDigest(deltaEnv); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1.0 EnvelopeDigest(delta) accepted relay_map_update: %v", err)
	}

	for _, badMinor := range []uint32{6, 99, math.MaxUint32} {
		if _, err := AuthorizationDigestForVersion(buildGoldenSnapshot().GetSnapshot(), badMinor); !errors.Is(err, ErrInvalidInput) || !errors.Is(err, controlproto.ErrUnsupportedVersion) {
			t.Fatalf("bad minor %d auth err = %v", badMinor, err)
		}
		if _, err := EnvelopeDigestForVersion(buildGoldenSnapshot(), badMinor); !errors.Is(err, ErrInvalidInput) || !errors.Is(err, controlproto.ErrUnsupportedVersion) {
			t.Fatalf("bad minor %d env err = %v", badMinor, err)
		}
	}

	// Invalid relay map on 1.1 rejected.
	badRev := buildGoldenSnapshot().GetSnapshot()
	badRev.RelayMap = &controlv1.RelayMap{Revision: 0}
	if _, err := AuthorizationDigestForVersion(badRev, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("revision 0 accepted: %v", err)
	}
	unsorted := buildGoldenSnapshot().GetSnapshot()
	unsorted.RelayMap = &controlv1.RelayMap{
		Revision: 1,
		Relays: []*controlv1.RelayEntry{
			{RelayId: vecRelay2ID, Hostname: "r2.test", TlsServerName: "r2.test", TcpPort: 443},
			{RelayId: vecRelay1ID, Hostname: "r1.test", TlsServerName: "r1.test", TcpPort: 443},
		},
	}
	if _, err := AuthorizationDigestForVersion(unsorted, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unsorted relay_map accepted: %v", err)
	}
	unknown := []byte{0x98, 0x06, 0x01}
	withUnknown := buildGoldenSnapshot().GetSnapshot()
	withUnknown.RelayMap = buildGoldenRelayMap()
	withUnknown.RelayMap.Relays[0].ProtoReflect().SetUnknown(unknown)
	if _, err := AuthorizationDigestForVersion(withUnknown, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown field in RelayEntry accepted: %v", err)
	}
}

func FuzzNetmapDigestsV11(f *testing.F) {
	for _, policy := range []*controlv1.NetmapEnvelope{goldenPolicyEnvelope(false, true), goldenPolicyEnvelope(true, false)} {
		seed, err := proto.Marshal(policy)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(seed)
	}
	env := buildGoldenSnapshot()
	env.ProtocolMinor = 1
	env.GetSnapshot().RelayMap = buildGoldenRelayMap()
	raw, err := proto.Marshal(env)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	envDisco := buildGoldenSnapshot()
	envDisco.ProtocolMinor = 1
	envDisco.GetSnapshot().Peers[0].DiscoPublicKey = testDiscoKey(0x42)
	rawDisco, err := proto.Marshal(envDisco)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(rawDisco)
	envBoth := proto.Clone(envDisco).(*controlv1.NetmapEnvelope)
	envBoth.GetSnapshot().RelayMap = buildGoldenRelayMap()
	rawBoth, err := proto.Marshal(envBoth)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(rawBoth)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > controlproto.MaxControlMessageBytes {
			return
		}
		for _, minor := range []uint32{1, 2} {
			decoded, err := controlproto.DecodeNetmapEnvelopeForVersion(data, minor)
			if err != nil {
				continue
			}
			d1, err1 := EnvelopeDigestForVersion(decoded, minor)
			d2, err2 := EnvelopeDigestForVersion(decoded, minor)
			if (err1 == nil) != (err2 == nil) || d1 != d2 {
				t.Fatalf("nondeterministic EnvelopeDigest: err1=%v err2=%v", err1, err2)
			}
			if snap := decoded.GetSnapshot(); snap != nil {
				a1, ea1 := AuthorizationDigestForVersion(snap, minor)
				a2, ea2 := AuthorizationDigestForVersion(snap, minor)
				if (ea1 == nil) != (ea2 == nil) || a1 != a2 {
					t.Fatalf("nondeterministic AuthorizationDigest: ea1=%v ea2=%v", ea1, ea2)
				}
			}
		}
	})
}
