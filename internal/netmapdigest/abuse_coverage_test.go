package netmapdigest

import (
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestAB04_DeltaDigestCollectionBounds(t *testing.T) {
	for _, field := range []string{"upsert_peers", "remove_peer_ids", "filter_grants"} {
		t.Run(field, func(t *testing.T) {
			for _, extra := range []int{0, 1} {
				delta := &controlv1.NetmapDelta{}
				for range controlproto.MaxPeersPerView + extra {
					switch field {
					case "upsert_peers":
						delta.UpsertPeers = append(delta.UpsertPeers, proto.Clone(buildGoldenSnapshot().GetSnapshot().Peers[0]).(*controlv1.PeerView))
					case "remove_peer_ids":
						delta.RemovePeerIds = append(delta.RemovePeerIds, vecPeerBID)
					case "filter_grants":
						if delta.FilterUpdate == nil {
							delta.FilterUpdate = &controlv1.InboundFilterUpdate{ReplaceAll: true}
						}
						delta.FilterUpdate.Grants = append(delta.FilterUpdate.Grants, proto.Clone(buildGoldenSnapshot().GetSnapshot().InboundGrants[0]).(*controlv1.InboundEchoGrant))
					}
				}
				env := buildGoldenSnapshot()
				env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: delta}
				// ADR-046 / AB-04: exercise each digest bound directly. Repeated
				// IDs isolate collection limits; semantic uniqueness is validated
				// by controlproto before a digest becomes stream authority.
				digest, err := EnvelopeDigest(env)
				if extra == 0 {
					if err != nil {
						t.Fatalf("at-limit digest rejected: %v", err)
					}
				} else if !errors.Is(err, ErrInvalidInput) || digest != [32]byte{} {
					t.Fatal("over-limit delta did not return invalid input and zero digest")
				}
			}
		})
	}
}
