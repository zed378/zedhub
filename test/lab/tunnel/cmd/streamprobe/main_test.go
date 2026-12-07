package main

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestObservationOptsIntoKeepalive(t *testing.T) {
	req, err := (&observation{}).BuildSubscribeRequest(context.Background(), controlproto.ProtocolVersion{Major: 1})
	if err != nil || !req.GetAcceptsKeepalive() {
		t.Fatalf("subscribe request = %v, %v; accepts_keepalive must be true", req, err)
	}
}

func TestAB21_ObservationRequiresSnapshotAndBinding(t *testing.T) {
	for _, env := range []*controlv1.NetmapEnvelope{
		nil,
		{NetworkId: "other", RecipientNodeId: "node", Seq: 1},
		{NetworkId: "network", RecipientNodeId: "node", Seq: 1},
		{NetworkId: "network", RecipientNodeId: "node", Seq: 1,
			Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}},
	} {
		o := observation{network: "network", node: "node"}
		if o.HandleNetmap(context.Background(), env) == nil {
			t.Fatal("accepted missing snapshot or foreign binding")
		}
	}
}

func TestObservationRefusesRegression(t *testing.T) {
	o := observation{network: "network", node: "node"}
	e := &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}}
	if err := o.HandleNetmap(context.Background(), e); err != nil {
		t.Fatal("initial observation refused")
	}
	if err := o.HandleNetmap(context.Background(), e); err == nil {
		t.Fatal("repeated sequence accepted")
	}
}
