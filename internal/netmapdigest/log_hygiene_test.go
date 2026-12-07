package netmapdigest

import (
	"errors"
	"strings"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB21_DigestErrorsExcludeCanaries(t *testing.T) {
	// AB-21 / ADR-088: logging rejected field contents or a partial canonical
	// preimage would leak peer metadata or accidentally supplied credentials.
	const canary = "zhpa_synthetic-secret-canary\nsynthetic-lab-route.invalid"
	oversized := strings.Repeat(canary, 2)
	cases := []struct {
		name   string
		mutate func(*controlv1.NetmapEnvelope)
	}{
		{"network", func(e *controlv1.NetmapEnvelope) { e.NetworkId = canary }},
		{"recipient", func(e *controlv1.NetmapEnvelope) { e.RecipientNodeId = canary }},
		{"self_id", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Self.NodeId = canary }},
		{"self_network", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Self.NetworkId = canary }},
		{"self_key", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Self.NodePublicKey = []byte(canary) }},
		{"self_address", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Self.Addresses = []string{canary} }},
		{"peer_id", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Peers[0].NodeId = canary }},
		{"peer_key", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Peers[0].NodePublicKey = []byte(canary) }},
		{"peer_address", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Peers[0].AllowedIps = []string{oversized} }},
		{"peer_endpoint", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Peers[0].Endpoints = []string{oversized} }},
		{"grant_id", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().InboundGrants[0].GrantId = canary }},
		{"grant_source", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().InboundGrants[0].SourceNodeId = canary }},
		{"grant_address", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().InboundGrants[0].SourceIps = []string{oversized} }},
	}
	check := func(t *testing.T, digest [32]byte, err error) {
		t.Helper()
		if !errors.Is(err, ErrInvalidInput) || digest != [32]byte{} {
			t.Fatal("invalid field did not return a zero digest and invalid-input category")
		}
		for cause := err; cause != nil; cause = errors.Unwrap(cause) {
			for _, marker := range []string{canary, "zhpa_synthetic-secret-canary", "synthetic-lab-route.invalid"} {
				if strings.Contains(cause.Error(), marker) {
					t.Fatal("digest error chain disclosed synthetic input")
				}
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := buildGoldenSnapshot()
			tc.mutate(env)
			digest, err := EnvelopeDigest(env)
			check(t, digest, err)
			if tc.name == "network" || tc.name == "recipient" {
				return
			}
			digest, err = AuthorizationDigest(env.GetSnapshot())
			check(t, digest, err)
			snap := env.GetSnapshot()
			env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{
				SelfUpdate: snap.Self, UpsertPeers: snap.Peers,
				FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true, Grants: snap.InboundGrants},
			}}
			digest, err = EnvelopeDigest(env)
			check(t, digest, err)
		})
	}
	t.Run("removed_peer", func(t *testing.T) {
		env := buildGoldenSnapshot()
		env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{RemovePeerIds: []string{canary}}}
		digest, err := EnvelopeDigest(env)
		check(t, digest, err)
	})
}
