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

const vecHomeRelayID = "99999999-9999-4999-8999-999999999999"

var vecCandidates = []string{"10.0.0.2:51820", "198.18.0.2:40000", "[2606:4700::2]:51820"}

// withV4Fields gives peer B a disco key, a home relay and candidates, and peer C
// only a home relay. Both builders list C before B; the canonical order is B, C.
func withV4Fields(env *controlv1.NetmapEnvelope) *controlv1.NetmapEnvelope {
	peers := env.GetSnapshot().GetPeers()
	if d := env.GetDelta(); d != nil {
		peers = d.GetUpsertPeers()
	}
	peers[0].DiscoPublicKey = nil
	peers[0].HomeRelayId = vecHomeRelayID
	peers[1].DiscoPublicKey = testDiscoKey(0x42)
	peers[1].HomeRelayId = vecHomeRelayID
	peers[1].Candidates = slices.Clone(vecCandidates)
	return env
}

func appendVecString(dst []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(dst, uint32(len(s))), s...)
}

func TestNetmapDigest_V4Vectors(t *testing.T) {
	sortedRM := buildGoldenRelayMap()
	sortedRM.Relays[0].Addresses = []string{"198.51.100.10", "2001:db8::10"}
	for _, tc := range []struct {
		name  string
		build func(bool) *controlv1.NetmapEnvelope
		relay bool
		want  string
	}{
		{"snapshot", buildGoldenV3Snapshot, false, "653ad29044c9c5e11ced9586bc7250dd41170dbb043910fcdaa33c562afa75b6"},
		{"snapshot with relay map", buildGoldenV3Snapshot, true, "78a856c60829d2a746369562ebb51372a82832e07064f36d658c3b4dab27a31b"},
		{"delta", buildGoldenV3Delta, false, "a1cfc978a08e3bfa1e9a2b001b5ab8803b97d6f7f2dd8c290fa0d90e076f0d78"},
		{"delta with relay map", buildGoldenV3Delta, true, "f966edb729b6b7668da71418d43e425ec80080bd356ddc292c99b754f69df588"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := tc.build(false)
			peers := base.GetSnapshot().GetPeers()
			if d := base.GetDelta(); d != nil {
				peers = d.GetUpsertPeers()
			}
			for _, p := range peers {
				p.DiscoPublicKey = nil
			}
			v1, err := envelopePreimage(base)
			if err != nil {
				t.Fatal(err)
			}
			want := append([]byte(EnvelopeDigestDomainV4), v1[len(EnvelopeDigestDomain):]...)
			want = append(want, 0x07) // peer B: all three fields
			want = appendVecString(want, string(testDiscoKey(0x42)))
			want = appendVecString(want, vecHomeRelayID)
			want = binary.BigEndian.AppendUint32(want, uint32(len(vecCandidates)))
			for _, c := range vecCandidates {
				want = appendVecString(want, c)
			}
			want = append(want, 0x02) // peer C: home relay only
			want = appendVecString(want, vecHomeRelayID)
			if tc.relay {
				want = appendExpectedRelayMap(append(want, 1), sortedRM)
			} else {
				want = append(want, 0)
			}

			env := withV4Fields(tc.build(tc.relay))
			got, err := envelopePreimageForVersion(env, 1)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("v4 preimage mismatch: got %d bytes, want %d", len(got), len(want))
			}
			sum, err := EnvelopeDigestForVersion(env, 1)
			if err != nil || sum != sha256.Sum256(want) {
				t.Fatalf("v4 digest does not hash the preimage: %v", err)
			}
			if h := hex.EncodeToString(sum[:]); h != tc.want {
				t.Fatalf("v4 digest = %s, want %s", h, tc.want)
			}
		})
	}
}

func TestNetmapDigest_V4SensitivityAndRefusals(t *testing.T) {
	base := withV4Fields(buildGoldenV3Snapshot(true))
	ref, err := EnvelopeDigestForVersion(base, 1)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]string{ref: "base"}
	for name, mutate := range map[string]func(b, c *controlv1.PeerView){
		"home relay changed":      func(b, _ *controlv1.PeerView) { b.HomeRelayId = vecNetworkID },
		"home relay cleared":      func(_, c *controlv1.PeerView) { c.HomeRelayId = "" },
		"candidate removed":       func(b, _ *controlv1.PeerView) { b.Candidates = b.Candidates[1:] },
		"candidates cleared":      func(b, _ *controlv1.PeerView) { b.Candidates = nil },
		"candidates on the other": func(b, c *controlv1.PeerView) { b.Candidates, c.Candidates = nil, b.Candidates },
		"disco key cleared":       func(b, _ *controlv1.PeerView) { b.DiscoPublicKey = nil },
	} {
		env := proto.Clone(base).(*controlv1.NetmapEnvelope)
		mutate(env.GetSnapshot().Peers[1], env.GetSnapshot().Peers[0])
		d, err := EnvelopeDigestForVersion(env, 1)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other, dup := seen[d]; dup {
			t.Errorf("%s has the digest of %s", name, other)
		}
		seen[d] = name
	}
	swapped := proto.Clone(base).(*controlv1.NetmapEnvelope)
	slices.Reverse(swapped.GetSnapshot().Peers)
	if d, err := EnvelopeDigestForVersion(swapped, 1); err != nil || d != ref {
		t.Errorf("peer order changed the digest: %v", err)
	}

	for name, mutate := range map[string]func(*controlv1.PeerView){
		"bad home relay":       func(p *controlv1.PeerView) { p.HomeRelayId = "relay" },
		"bad candidate":        func(p *controlv1.PeerView) { p.Candidates = []string{"host:1"} },
		"unsorted candidates":  func(p *controlv1.PeerView) { slices.Reverse(p.Candidates) },
		"duplicate candidates": func(p *controlv1.PeerView) { p.Candidates[1] = p.Candidates[0] },
	} {
		env := proto.Clone(base).(*controlv1.NetmapEnvelope)
		mutate(env.GetSnapshot().Peers[1])
		if _, err := EnvelopeDigestForVersion(env, 1); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: err = %v, want ErrInvalidInput", name, err)
		}
	}
	old := withV4Fields(buildGoldenV3Snapshot(false))
	old.ProtocolMinor = 0
	old.GetSnapshot().Peers[1].DiscoPublicKey = nil
	if _, err := EnvelopeDigestForVersion(old, 0); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("1.0 digest accepted 1.1 fields: %v", err)
	}
}

// ADR-180: publishing a relay or candidates is no policy change, so an agent
// must not see a new authorization digest under the same policy revision.
func TestAuthorizationDigest_UnchangedByPathFields(t *testing.T) {
	plain := buildGoldenV3Snapshot(false).GetSnapshot()
	want, err := AuthorizationDigestForVersion(plain, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := AuthorizationDigestForVersion(withV4Fields(buildGoldenV3Snapshot(true)).GetSnapshot(), 1)
	if err != nil || got != want {
		t.Fatalf("home relay or candidates changed the authorization digest: %v", err)
	}
}
