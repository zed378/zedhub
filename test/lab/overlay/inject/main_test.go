package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestBuildPacketAllKinds(t *testing.T) {
	src4 := netip.MustParseAddr("100.64.10.2")
	dst4 := netip.MustParseAddr("100.64.10.3")
	src6 := netip.MustParseAddr("fd00:db8::2")
	dst6 := netip.MustParseAddr("fd00:db8::3")

	v4Kinds := []struct {
		kind     PacketKind
		proto    byte
		fragMask uint16
	}{
		{KindEchoReq, 1, 0},
		{KindEchoReqBadCode, 1, 0},
		{KindEchoRep, 1, 0},
		{KindICMPErrUnreach, 1, 0},
		{KindICMPErrFrag, 1, 0},
		{KindICMPErrTime, 1, 0},
		{KindICMPErrParam, 1, 0},
		{KindFragFirst, 1, 0x2000},
		{KindFragTrailing, 1, 0x0002},
		{KindTCPSYN, 6, 0},
		{KindUDP, 17, 0},
	}
	for _, tc := range v4Kinds {
		pkt, err := BuildPacket(PacketSpec{Src: src4, Dst: dst4, Kind: tc.kind, ID: 0x4150, Seq: 7})
		if err != nil {
			t.Fatalf("IPv4 BuildPacket(%s): %v", tc.kind, err)
		}
		if len(pkt) < ipv4HeaderLen || pkt[0]>>4 != 4 || pkt[9] != tc.proto {
			t.Fatalf("IPv4 %s invalid header: ver=%d proto=%d len=%d", tc.kind, pkt[0]>>4, pkt[9], len(pkt))
		}
		if inetChecksum(pkt[:ipv4HeaderLen]) != 0 {
			t.Fatalf("IPv4 %s invalid IP header checksum", tc.kind)
		}
		if got := binary.BigEndian.Uint16(pkt[6:8]); got != tc.fragMask {
			t.Fatalf("IPv4 %s frag_off=%#x, want %#x", tc.kind, got, tc.fragMask)
		}
	}

	v6Kinds := []struct {
		kind    PacketKind
		nextHdr byte
	}{
		{KindEchoReq, 58},
		{KindEchoReqBadCode, 58},
		{KindEchoRep, 58},
		{KindICMPErrUnreach, 58},
		{KindICMPErrFrag, 58},
		{KindICMPErrTime, 58},
		{KindICMPErrParam, 58},
		{KindFragAtomic, 44},
		{KindFragFirst, 44},
		{KindFragTrailing, 44},
		{KindExtHopFrag, 0},
		{KindExtDestOpts, 60},
		{KindTCPSYN, 6},
		{KindUDP, 17},
	}
	for _, tc := range v6Kinds {
		pkt, err := BuildPacket(PacketSpec{Src: src6, Dst: dst6, Kind: tc.kind, ID: 0x4150, Seq: 7})
		if err != nil {
			t.Fatalf("IPv6 BuildPacket(%s): %v", tc.kind, err)
		}
		if len(pkt) < ipv6HeaderLen || pkt[0]>>4 != 6 || pkt[6] != tc.nextHdr {
			t.Fatalf("IPv6 %s invalid header: ver=%d nextHdr=%d len=%d", tc.kind, pkt[0]>>4, pkt[6], len(pkt))
		}
	}
}

func TestBuildPacketRejectsInvalidInputs(t *testing.T) {
	v4 := netip.MustParseAddr("100.64.10.2")
	v6 := netip.MustParseAddr("fd00:db8::2")
	if _, err := BuildPacket(PacketSpec{Src: v4, Dst: v6, Kind: KindEchoReq}); err == nil {
		t.Fatal("expected mixed-family rejection")
	}
	if _, err := BuildPacket(PacketSpec{Src: v4, Dst: v4, Kind: KindFragAtomic}); err == nil {
		t.Fatal("expected IPv6-only kind rejection on IPv4")
	}
	if _, err := ParsePacketKind("unknown-kind"); err == nil {
		t.Fatal("expected unknown kind rejection")
	}
}

type fakeFaultApplier struct {
	gateOpen       bool
	integrityError error
}

func (a *fakeFaultApplier) ApplyView(_ context.Context, _ agentnetmap.CandidateView) error {
	a.gateOpen = true
	return nil
}

func (a *fakeFaultApplier) OnIntegrityError(_ context.Context, err error) {
	a.gateOpen = false
	a.integrityError = err
}

func TestFaultEnvelopesTriggerReceiverIntegrityError(t *testing.T) {
	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	selfPub, err := generateSyntheticX25519PubKey()
	if err != nil {
		t.Fatal(err)
	}
	peerPub, err := generateSyntheticX25519PubKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rec := &store.NodeRecord{
		Node: store.Node{
			NodeID:    nodeID,
			NetworkID: netID,
			State:     store.NodeStateActive,
		},
		ActiveKey: store.NodePublicKey{
			NodePubKey: selfPub,
			ExpiresAt:  now.Add(30 * 24 * time.Hour).Unix(),
		},
		Allocation: store.AddressAllocation{
			IPv4: [4]byte{100, 64, 20, 2},
			IPv6: netip.MustParseAddr("fd00:db8::2").As16(),
		},
	}

	snapEnv, err := buildFaultInitialSnapshot(rec, faultSyntheticPeerID, peerPub, now)
	if err != nil {
		t.Fatalf("buildFaultInitialSnapshot: %v", err)
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelope(snapEnv); err != nil {
		t.Fatalf("ValidateStrictP1NetmapEnvelope(snapshot): %v", err)
	}

	for _, mode := range []FaultMode{FaultSameRevConflict, FaultRevRegression} {
		t.Run(string(mode), func(t *testing.T) {
			applier := &fakeFaultApplier{}
			rx, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
				NetworkID:      netID.String(),
				NodeID:         nodeID.String(),
				SelfNodePubKey: selfPub,
				Applier:        applier,
			})
			if err != nil {
				t.Fatalf("NewReceiver: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := rx.HandleNetmap(ctx, snapEnv); err != nil {
				t.Fatalf("HandleNetmap(snapshot): %v", err)
			}
			if !applier.gateOpen {
				t.Fatal("expected gateOpen=true after valid snapshot")
			}

			deltaEnv, err := buildFaultDelta(netID.String(), nodeID.String(), faultSyntheticPeerID, mode, now.Add(time.Second))
			if err != nil {
				t.Fatalf("buildFaultDelta: %v", err)
			}
			if err := controlproto.ValidateStrictP1NetmapEnvelope(deltaEnv); err != nil {
				t.Fatalf("ValidateStrictP1NetmapEnvelope(delta): %v", err)
			}
			err = rx.HandleNetmap(ctx, deltaEnv)
			if !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
				t.Fatalf("expected ErrPolicyRevisionConflict, got %v", err)
			}
			if applier.gateOpen {
				t.Fatal("expected gateOpen=false after policy_revision integrity error")
			}
			if !errors.Is(applier.integrityError, agentnetmap.ErrPolicyRevisionConflict) {
				t.Fatalf("expected OnIntegrityError(ErrPolicyRevisionConflict), got %v", applier.integrityError)
			}
		})
	}

	validDelta, err := buildFaultDelta(netID.String(), nodeID.String(), faultSyntheticPeerID, FaultValidDelta, now.Add(time.Second))
	if err != nil {
		t.Fatalf("buildFaultDelta(valid): %v", err)
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelope(validDelta); err != nil {
		t.Fatalf("ValidateStrictP1NetmapEnvelope(validDelta): %v", err)
	}
}

func TestRunRejectsInvalidFlagsAndModes(t *testing.T) {
	var out, errBuf bytes.Buffer
	cases := [][]string{
		{"-mode=unknown"},
		{"-mode=send-tun", "-src=bad", "-dst=100.64.10.3", "-kind=echo-req"},
		{"-mode=observe", "-wg-port=0"},
		{"-mode=fault-controller", "-fault-mode=bogus", "-listen=127.0.0.1:443", "-controller-id=c", "-db=d", "-pepper-file=p", "-tls-cert=c", "-tls-key=k", "-trigger-file=t"},
	}
	for _, args := range cases {
		out.Reset()
		errBuf.Reset()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := run(ctx, args, &out, &errBuf)
		cancel()
		if err == nil {
			t.Fatalf("expected error for args %v", args)
		}
	}
	_ = controlv1.NetmapEnvelope{}
}
