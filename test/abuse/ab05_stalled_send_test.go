package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// TestAB05_ControlTransport_StalledSend exercises a real loopback TLS 1.3 gRPC
// stream where an authenticated subscriber stops reading so controller Send
// blocks behind HTTP/2 flow control (ADR-046, ADR-144, ADR-148, AB-05).
func TestAB05_ControlTransport_StalledSend(t *testing.T) {
	const (
		writeDeadline   = 300 * time.Millisecond
		stalledSnapNum  = 6 // < MaxSubscriberQueueEntries (8); total ~108 KiB > 64 KiB HTTP/2 window, < 512 KiB queue byte cap.
		healthyMeanNum  = 4
		healthyPostSeq  = 5
		baseTestTimeout = 15 * time.Second
	)

	largeSnap := makeMaxSizeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)
	snapWireBytes := proto.Size(largeSnap)
	if snapWireBytes*stalledSnapNum <= 65535 {
		t.Fatalf("stalled snapshots too small to fill 64 KiB HTTP/2 window: %d * %d = %d bytes", stalledSnapNum, snapWireBytes, snapWireBytes*stalledSnapNum)
	}
	if snapWireBytes*stalledSnapNum >= controlproto.MaxSubscriberQueueBytes {
		t.Fatalf("stalled snapshots would overflow byte queue instead of stalling Send: %d * %d = %d bytes", stalledSnapNum, snapWireBytes, snapWireBytes*stalledSnapNum)
	}

	pki := newSyntheticPKI(t, "controller.test")
	adm := transport.NewAdmissionController(nil)
	chal := newMockChallengeHandler(abCtrlNodeUUID)

	var (
		mu              sync.Mutex
		stalledStart    time.Time
		stalledEnd      time.Time
		stalledAttempt  int
		stalledQueued   = make(chan struct{})
		stalledDone     = make(chan struct{})
		stalledOnce     sync.Once
		queuedOnce      sync.Once
		replReady       = make(chan struct{})
		replOnce        sync.Once
		healthySendCh   = make(chan uint64, 16)
		healthyInitCh   = make(chan struct{})
		healthyInitOnce sync.Once
		healthyDone     = make(chan struct{})
	)

	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		Admission:        adm,
		ChallengeHandler: chal,
		WriteDeadline:    writeDeadline,
		NetmapStreamer: &mockNetmapStreamer{
			onSubscribe: func(sCtx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
				switch session.NodeID {
				case abCtrlNodeUUID:
					mu.Lock()
					stalledAttempt++
					attempt := stalledAttempt
					mu.Unlock()
					if attempt == 1 {
						mu.Lock()
						stalledStart = time.Now()
						mu.Unlock()
						for seq := uint64(1); seq <= stalledSnapNum; seq++ {
							if err := sender.Send(makeMaxSizeValidSnapshot(session.NetworkID, session.NodeID, seq)); err != nil {
								return err
							}
						}
						queuedOnce.Do(func() { close(stalledQueued) })
						<-sCtx.Done()
						mu.Lock()
						stalledEnd = time.Now()
						mu.Unlock()
						stalledOnce.Do(func() { close(stalledDone) })
						// Match netmap.Hub.StreamNetmap so Connect returns the writer's deadline error.
						return nil
					}
					if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
						return err
					}
					replOnce.Do(func() { close(replReady) })
					<-sCtx.Done()
					return nil

				case abCtrlPeerUUID:
					if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
						return err
					}
					healthyInitOnce.Do(func() { close(healthyInitCh) })
					defer close(healthyDone)
					for {
						select {
						case <-sCtx.Done():
							return nil
						case seq := <-healthySendCh:
							if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, seq)); err != nil {
								return err
							}
						}
					}
				default:
					return errors.New("unexpected node id")
				}
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), baseTestTimeout)
	defer cancel()

	// Separate TLS 1.3 HTTP/2 connections isolate stream flow control from shared-connection HoL.
	healthyCC, healthyClient := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	// A fixed window: grpc-go otherwise may grow it from its bandwidth estimate
	// until all snapshots fit, and then nothing stalls.
	stalledCC, stalledClient := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test",
		grpc.WithStaticStreamWindowSize(65535), grpc.WithStaticConnWindowSize(65535))

	healthyAuth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlPeerUUID)
	stHealthy, err := healthyClient.Connect(ctx)
	if err != nil {
		t.Fatalf("healthy Connect failed: %v", err)
	}
	authenticateRawStream(t, stHealthy, healthyAuth)
	if err := stHealthy.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	}); err != nil {
		t.Fatalf("healthy subscribe failed: %v", err)
	}

	healthySeqCh := make(chan uint64, 32)
	healthyRecvErr := make(chan error, 1)
	go func() {
		defer close(healthyRecvErr)
		for {
			msg, rErr := stHealthy.Recv()
			if rErr != nil {
				healthyRecvErr <- rErr
				return
			}
			seq := msg.GetNetmap().GetSeq()
			healthySeqCh <- seq
		}
	}()

	select {
	case <-healthyInitCh:
	case <-ctx.Done():
		t.Fatalf("healthy subscriber did not start: %v", ctx.Err())
	}
	expectHealthySeq(t, ctx, healthySeqCh, 1, "initial healthy snapshot")

	// Authenticate before snapshotting baseGoroutines so stalledCC's TLS/HTTP/2
	// connection goroutines are already live; only Connect's stream workers remain.
	stalledAuth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
	stStalled, err := stalledClient.Connect(ctx)
	if err != nil {
		t.Fatalf("stalled Connect failed: %v", err)
	}
	authenticateRawStream(t, stStalled, stalledAuth)
	baseGoroutines := runtime.NumGoroutine()
	// Deliberately never call stStalled.Recv() until after the server ends the stream.
	if err := stStalled.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	}); err != nil {
		t.Fatalf("stalled subscribe failed: %v", err)
	}

	select {
	case <-stalledQueued:
	case <-ctx.Done():
		t.Fatalf("stalled snapshots were not queued: %v", ctx.Err())
	}

	// Send updates to the healthy subscriber while the stalled stream is blocked behind flow control.
	for seq := uint64(2); seq <= healthyMeanNum; seq++ {
		healthySendCh <- seq
		select {
		case <-stalledDone:
			t.Fatalf("stalled stream ended before healthy subscriber received seq %d", seq)
		case got := <-healthySeqCh:
			if got != seq {
				t.Fatalf("healthy received seq %d while stalled blocked, want %d", got, seq)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for healthy seq %d during stall: %v", seq, ctx.Err())
		}
	}

	select {
	case <-stalledDone:
	case <-ctx.Done():
		t.Fatalf("stalled stream did not terminate within test timeout: %v", ctx.Err())
	}

	mu.Lock()
	elapsed := stalledEnd.Sub(stalledStart)
	mu.Unlock()
	if elapsed < writeDeadline {
		t.Fatalf("stalled stream ended early: elapsed=%v, want >= %v", elapsed, writeDeadline)
	}
	if elapsed > writeDeadline+2*time.Second {
		t.Fatalf("stalled stream outlived write deadline: elapsed=%v, deadline=%v", elapsed, writeDeadline)
	}

	// Before draining stStalled.Recv() or closing stalledCC, verify that Connect
	// released its stream slot and its Send/Recv/joinStreamWorkers goroutines
	// actually finished on their own (ADR-144, ADR-148). Wait slightly past
	// the 5 s streamJoinTimeout so a wedged Send surfaces as StreamJoinTimeout > 0.
	joinWaitDeadline := time.Now().Add(6 * time.Second)
	joinTick := time.NewTicker(10 * time.Millisecond)
	defer joinTick.Stop()
	for time.Now().Before(joinWaitDeadline) {
		snap := adm.Snapshot()
		if snap.ActiveStreams == 1 && runtime.NumGoroutine() <= baseGoroutines {
			break
		}
		if snap.StreamJoinTimeout > 0 {
			break
		}
		<-joinTick.C
	}
	snapBeforeDrain := adm.Snapshot()
	if snapBeforeDrain.StreamJoinTimeout != 0 {
		t.Errorf("StreamJoinTimeout = %d before draining/closing stalled client, want 0 (ADR-144/ADR-148; ActiveStreams=%d WriteDeadlineClosed=%d QueueOverflowClosed=%d elapsed=%v goroutines=%d base=%d snapBytes=%d)",
			snapBeforeDrain.StreamJoinTimeout, snapBeforeDrain.ActiveStreams, snapBeforeDrain.WriteDeadlineClosed, snapBeforeDrain.QueueOverflowClosed, elapsed, runtime.NumGoroutine(), baseGoroutines, snapWireBytes)
	}
	if snapBeforeDrain.ActiveStreams != 1 {
		t.Errorf("ActiveStreams = %d after stalled stream ended (only healthy should remain), want 1", snapBeforeDrain.ActiveStreams)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines {
		t.Errorf("stalled stream goroutines did not finish while unread client stayed open: got=%d, base=%d, StreamJoinTimeout=%d",
			got, baseGoroutines, snapBeforeDrain.StreamJoinTimeout)
	}

	// Only read after verifying server-side teardown so the client never drained the flow-control window early.
	var drained int
	var stalledErr error
	for {
		_, rErr := stStalled.Recv()
		if rErr != nil {
			stalledErr = rErr
			break
		}
		drained++
		if drained > stalledSnapNum {
			t.Fatalf("stalled stream delivered more than %d snapshots", stalledSnapNum)
		}
	}
	// The client read nothing until the final write bound passed, so it sees the
	// reset instead of the DeadlineExceeded status.
	if status.Code(stalledErr) != codes.Internal {
		t.Fatalf("stalled stream terminal err = %v (code %v), want a stream reset (drained=%d, snapBytes=%d)",
			stalledErr, status.Code(stalledErr), drained, snapWireBytes)
	}

	snapAfterStall := adm.Snapshot()
	if snapAfterStall.WriteDeadlineClosed != 1 {
		t.Fatalf("WriteDeadlineClosed = %d, want 1 (QueueOverflowClosed=%d, StreamJoinTimeout=%d, drained=%d)",
			snapAfterStall.WriteDeadlineClosed, snapAfterStall.QueueOverflowClosed, snapAfterStall.StreamJoinTimeout, drained)
	}
	if snapAfterStall.QueueOverflowClosed != 0 {
		t.Fatalf("QueueOverflowClosed = %d, want 0 (expected HTTP/2 flow-control write deadline, not queue overflow)",
			snapAfterStall.QueueOverflowClosed)
	}

	// Healthy subscriber continues receiving after the stalled stream terminates.
	healthySendCh <- healthyPostSeq
	expectHealthySeq(t, ctx, healthySeqCh, healthyPostSeq, "post-stall healthy snapshot")

	// The stalled node's slot must be free so a replacement stream is immediately admitted.
	replCC, replClient := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	stRepl, err := replClient.Connect(ctx)
	if err != nil {
		t.Fatalf("replacement Connect failed: %v", err)
	}
	authenticateRawStream(t, stRepl, stalledAuth)
	if err := stRepl.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	}); err != nil {
		t.Fatalf("replacement subscribe failed: %v", err)
	}
	if _, err := stRepl.Recv(); err != nil {
		t.Fatalf("replacement snapshot Recv failed: %v", err)
	}
	select {
	case <-replReady:
	case <-ctx.Done():
		t.Fatalf("replacement stream did not reach StreamNetmap: %v", ctx.Err())
	}

	_ = stRepl.CloseSend()
	_ = stHealthy.CloseSend()
	_ = stalledCC.Close()
	_ = replCC.Close()
	_ = healthyCC.Close()

	select {
	case <-healthyDone:
	case <-ctx.Done():
		t.Fatalf("healthy StreamNetmap did not exit: %v", ctx.Err())
	}
	select {
	case err := <-healthyRecvErr:
		t.Logf("healthy reader ended: %v", err)
	case <-ctx.Done():
		t.Fatalf("healthy reader goroutine did not exit: %v", ctx.Err())
	}

	// Wait with bounded polling for deferred releaseStream to run.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) && adm.Snapshot().ActiveStreams != 0 {
		<-joinTick.C
	}
	finalSnap := adm.Snapshot()
	if finalSnap.ActiveStreams != 0 {
		t.Fatalf("ActiveStreams = %d after closing streams, want 0", finalSnap.ActiveStreams)
	}
	if finalSnap.StreamJoinTimeout != 0 {
		t.Fatalf("StreamJoinTimeout = %d, want 0 (ADR-144/ADR-148)", finalSnap.StreamJoinTimeout)
	}
}

func expectHealthySeq(t *testing.T, ctx context.Context, ch <-chan uint64, want uint64, label string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("%s: got seq %d, want %d", label, got, want)
		}
	case <-ctx.Done():
		t.Fatalf("%s: timed out waiting for seq %d: %v", label, want, ctx.Err())
	}
}

// makeMaxSizeValidSnapshot builds a valid P1 NetmapEnvelope near the 49-peer,
// 49-grant ceiling (~18 KiB) so 6 queued snapshots exceed the 64 KiB HTTP/2
// stream window without exceeding the 8-entry / 512 KiB subscriber queue.
func makeMaxSizeValidSnapshot(networkID, nodeID string, seq uint64) *controlv1.NetmapEnvelope {
	const keyExpiryUnix int64 = 1_900_000_000
	peers := make([]*controlv1.PeerView, 0, controlproto.MaxPeersPerView)
	grants := make([]*controlv1.InboundEchoGrant, 0, controlproto.MaxInboundGrantsPerView)
	for i := 1; i <= controlproto.MaxPeersPerView; i++ {
		peerID := formatTestUUID(1000 + i)
		v4 := fmt.Sprintf("100.64.1.%d/32", i)
		v6 := fmt.Sprintf("fd00:1111:2222:3333:4444:5555:6666:%04x/128", i)
		ep := fmt.Sprintf("[fd00:1111:2222:3333:4444:5555:6666:%04x]:51820", i)
		pub := make([]byte, controlproto.WireGuardPublicKeySize)
		pub[0] = byte(i)
		peers = append(peers, &controlv1.PeerView{
			NodeId:              peerID,
			NodePublicKey:       pub,
			AllowedIps:          []string{v4, v6},
			Endpoints:           []string{ep},
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodeKeyExpiresUnixS: keyExpiryUnix,
			MayInitiateEcho:     true,
		})
		grantID := strings.Repeat("g", controlproto.MaxGrantIDBytes-4) + fmt.Sprintf("%04d", i)
		grants = append(grants, &controlv1.InboundEchoGrant{
			GrantId:      grantID,
			SourceNodeId: peerID,
			SourceIps:    []string{v4, v6},
		})
	}
	selfPub := make([]byte, controlproto.WireGuardPublicKeySize)
	selfPub[0] = 0xAA
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     0,
		NetworkId:         networkID,
		RecipientNodeId:   nodeID,
		HistoryEpoch:      1,
		Seq:               seq,
		BaseSeq:           0,
		PolicyRevision:    seq,
		LeaseIssuedUnixS:  1_800_000_000,
		LeaseExpiresUnixS: 1_800_003_600,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              nodeID,
					NetworkId:           networkID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       selfPub,
					Addresses:           []string{"100.64.0.1/32", "fd00:1111:2222:3333:4444:5555:6666:0000/128"},
					NodeKeyExpiresUnixS: keyExpiryUnix,
				},
				Peers:         peers,
				InboundGrants: grants,
			},
		},
	}
}
