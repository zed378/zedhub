package main

import (
	"context"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// AB-04/ADR-119: observation consumes decoded control envelopes, whose
// transport already bounds messages to 1 MiB. Never dial from a fuzz target.
func FuzzStreamObservation(f *testing.F) {
	f.Add([]byte{})
	seed, err := proto.Marshal(&controlv1.NetmapEnvelope{
		NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1,
		PolicyRevision: 2,
		Payload:        &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	zeroRevision := &controlv1.NetmapEnvelope{
		NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
	}
	seed, err = proto.Marshal(zeroRevision)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		var envelope controlv1.NetmapEnvelope
		if proto.Unmarshal(data, &envelope) != nil {
			return
		}
		o := observation{network: "network", node: "node"}
		if o.HandleNetmap(context.Background(), &envelope) != nil {
			if o.count != 0 {
				t.Fatal("refused first observation changed count")
			}
			return
		}
		if o.count != 1 || o.first.IsZero() || o.epoch == 0 || o.seq == 0 {
			t.Fatal("accepted observation violates continuity bounds")
		}
		if o.HandleNetmap(context.Background(), &envelope) == nil || o.count != 1 {
			t.Fatal("duplicate observation advanced continuity")
		}
		for _, mutation := range []func(*controlv1.NetmapEnvelope){
			func(next *controlv1.NetmapEnvelope) {
				next.HistoryEpoch = o.epoch + 1
				if next.HistoryEpoch == 0 {
					next.HistoryEpoch = 1
				}
				next.Seq = o.seq + 1
			},
			func(next *controlv1.NetmapEnvelope) { next.Seq = o.seq },
		} {
			next := proto.Clone(&envelope).(*controlv1.NetmapEnvelope)
			next.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}
			mutation(next)
			if o.HandleNetmap(context.Background(), next) == nil || o.count != 1 {
				t.Fatal("invalid continuation advanced observation")
			}
		}
		// AB-04/P1-14: a zero revision cannot regress. Establish a nonzero
		// baseline and fresh sequence so only revision ordering can reject it.
		initial := proto.Clone(&envelope).(*controlv1.NetmapEnvelope)
		initial.Seq = 1
		if initial.PolicyRevision == 0 {
			initial.PolicyRevision = 1
		}
		policy := observation{network: "network", node: "node"}
		if policy.HandleNetmap(context.Background(), initial) != nil {
			t.Fatal("revision baseline refused")
		}
		next := proto.Clone(initial).(*controlv1.NetmapEnvelope)
		next.Seq = 2
		next.PolicyRevision--
		next.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}
		if policy.HandleNetmap(context.Background(), next) == nil || policy.count != 1 || policy.seq != 1 || policy.revision != initial.PolicyRevision {
			t.Fatal("revision regression advanced observation")
		}
	})
}
