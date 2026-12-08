package netmapdigest

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestAB04_AB10_DigestFailureLeavesInputAndNoPartialResult(t *testing.T) {
	for _, field := range []string{"late peer", "late grant"} {
		t.Run(field, func(t *testing.T) {
			env := buildGoldenSnapshot()
			snap := env.GetSnapshot()
			switch field {
			case "late peer":
				snap.Peers = append(snap.Peers, nil)
			case "late grant":
				snap.InboundGrants = append(snap.InboundGrants, nil)
			}
			before := proto.Clone(env)
			// ADR-088 / AB-10: errors after encoding valid fields must not
			// return a usable partial digest or mutate the caller's view.
			for _, digest := range []func() ([32]byte, error){
				func() ([32]byte, error) { return AuthorizationDigest(snap) },
				func() ([32]byte, error) { return EnvelopeDigest(env) },
			} {
				got, err := digest()
				if !errors.Is(err, ErrInvalidInput) || got != [32]byte{} {
					t.Fatal("invalid view returned a digest or lost validation category")
				}
				if !proto.Equal(env, before) {
					t.Fatal("failed digest changed the caller's view")
				}
			}
			// Also verify the encoders never expose the partially built bytes.
			for _, encode := range []func() ([]byte, error){
				func() ([]byte, error) { return authorizationPreimage(snap) },
				func() ([]byte, error) { return envelopePreimage(env) },
			} {
				got, err := encode()
				if !errors.Is(err, ErrInvalidInput) || got != nil {
					t.Fatal("invalid view returned a partial digest preimage")
				}
			}
			if field == "late peer" {
				snap.Peers = snap.Peers[:len(snap.Peers)-1]
			} else {
				snap.InboundGrants = snap.InboundGrants[:len(snap.InboundGrants)-1]
			}
			control := buildGoldenSnapshot()
			want, err := EnvelopeDigest(control)
			if err != nil {
				t.Fatal("valid control digest failed")
			}
			got, err := EnvelopeDigest(env)
			if err != nil || got != want {
				t.Fatal("failed digest contaminated the next valid result")
			}
		})
	}
}
