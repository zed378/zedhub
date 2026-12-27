package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

const testPathRelayID = "11111111-1111-4111-8111-111111111111"

func homeRelayAnswer(accepted bool) *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetHomeRelayResponse{
		SetHomeRelayResponse: &controlv1.SetHomeRelayResponse{Accepted: accepted},
	}}
}

func candidatesAnswer(count uint32) *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_PublishCandidatesResponse{
		PublishCandidatesResponse: &controlv1.PublishCandidatesResponse{AcceptedCount: count},
	}}
}

func testCandidate(class controlv1.CandidateClass, addrPort string) *controlv1.PublishedCandidate {
	return &controlv1.PublishedCandidate{Class: class, AddrPort: addrPort}
}

func startPathsServer(t *testing.T, handler func(controllerStream) error) (string, *x509.CertPool) {
	t.Helper()
	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, &compatMockServer{handler: handler})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = gs.Serve(ln)
	}()
	t.Cleanup(func() {
		gs.Stop()
		wg.Wait()
	})
	return "https://" + ln.Addr().String(), pool
}

func doHandshakeAndSubscribe(stream controllerStream, minor uint32) error {
	for _, msg := range []*controlv1.ControllerMessage{
		{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: minor}}},
		{Payload: &controlv1.ControllerMessage_Challenge{Challenge: &controlv1.MachineChallenge{
			Nonce:               bytes.Repeat([]byte{2}, controlproto.NonceSize),
			AttemptId:           bytes.Repeat([]byte{1}, controlproto.AttemptIDSize),
			ControllerBootEpoch: bytes.Repeat([]byte{3}, controlproto.BootEpochSize),
			ControllerId:        testV11CtrlID,
			SelectedMajor:       1,
			SelectedMinor:       minor,
		}}},
		{Payload: &controlv1.ControllerMessage_ProofResult{ProofResult: &controlv1.MachineChallengeProofResponse{}}},
	} {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if err := stream.Send(msg); err != nil {
			return err
		}
	}
	_, err := stream.Recv()
	return err
}

func startPathsClient(
	t *testing.T,
	minor uint32,
	pathsCfg *PathsConfig,
	discoCfg *DiscoConfig,
	beforeSnapshot func(controllerStream) error,
	after func(controllerStream) error,
) (*Client, <-chan error) {
	t.Helper()
	url, pool := startPathsServer(t, func(stream controllerStream) error {
		if err := doHandshakeAndSubscribe(stream, minor); err != nil {
			return err
		}
		if beforeSnapshot != nil {
			if err := beforeSnapshot(stream); err != nil {
				return err
			}
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(minor, 1, nil, [32]byte{1})},
		}); err != nil {
			return err
		}
		return after(stream)
	})

	cli, err := NewClient(ClientConfig{
		ControllerURL: url,
		RootCAs:       pool,
		Authenticator: stubAuthOK{},
		NetmapHandler: &captureNetmapHandler{},
		Disco:         discoCfg,
		Paths:         pathsCfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_, err := cli.dialAndRunOnce(ctx)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	return cli, done
}

func waitReady(t *testing.T) (*PathsConfig, <-chan bool) {
	t.Helper()
	ch := make(chan bool, 8)
	return &PathsConfig{OnStream: func(ready bool) { ch <- ready }}, ch
}

type signalNetmapHandler struct {
	onEnv func(*controlv1.NetmapEnvelope)
}

func (h *signalNetmapHandler) BuildSubscribeRequest(_ context.Context, selectedVer controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{
		ProtocolMajor: selectedVer.Major,
		ProtocolMinor: selectedVer.Minor,
	}, nil
}

func (h *signalNetmapHandler) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	if h.onEnv != nil {
		h.onEnv(env)
	}
	return nil
}

func testDeltaEnvelope(minor uint32, baseSeq, seq uint64) *controlv1.NetmapEnvelope {
	snap := testSnapshotEnvelope(minor, 1, nil, [32]byte{1})
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:   snap.ProtocolMajor,
		ProtocolMinor:   snap.ProtocolMinor,
		NetworkId:       snap.NetworkId,
		RecipientNodeId: snap.RecipientNodeId,
		HistoryEpoch:    snap.HistoryEpoch,
		BaseSeq:         baseSeq,
		Seq:             seq,
		PolicyRevision:  snap.PolicyRevision,
		Payload:         &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}},
	}
}

type fakePathStream struct {
	grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage]
	mu       sync.Mutex
	sent     []*controlv1.AgentMessage
	sendHook func(*controlv1.AgentMessage) error
}

func (f *fakePathStream) Send(msg *controlv1.AgentMessage) error {
	if f.sendHook != nil {
		if err := f.sendHook(msg); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.sent = append(f.sent, proto.Clone(msg).(*controlv1.AgentMessage))
	f.mu.Unlock()
	return nil
}

func (f *fakePathStream) sentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

// TestPaths_NilConfigUnavailable proves that with Paths nil both calls return
// ErrPathsUnavailable and any path response from the controller ends the stream.
func TestPaths_NilConfigUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  *controlv1.ControllerMessage
	}{
		{"home relay response", homeRelayAnswer(true)},
		{"candidates response", candidatesAnswer(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			cli, done := startPathsClient(t, 1, nil, nil, nil, func(stream controllerStream) error {
				close(entered)
				<-release
				if err := stream.Send(tc.msg); err != nil {
					return err
				}
				<-stream.Context().Done()
				return nil
			})
			receive(t, entered, "stream ready")
			if _, err := cli.SetHomeRelay(t.Context(), testPathRelayID); !errors.Is(err, ErrPathsUnavailable) {
				t.Fatalf("SetHomeRelay with nil config = %v, want ErrPathsUnavailable", err)
			}
			if _, err := cli.PublishCandidates(t.Context(), []*controlv1.PublishedCandidate{
				testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820"),
			}); !errors.Is(err, ErrPathsUnavailable) {
				t.Fatalf("PublishCandidates with nil config = %v, want ErrPathsUnavailable", err)
			}
			close(release)
			if err := receive(t, done, "stream end"); !errors.Is(err, errUnexpectedPathMessage) {
				t.Fatalf("stream ended with %v, want errUnexpectedPathMessage", err)
			}
		})
	}
}

// TestPaths_SetHomeRelayRoundTripAndEmptyClears proves accepted true/false and
// empty relay_id clearing over a protocol 1.1 stream.
func TestPaths_SetHomeRelayRoundTripAndEmptyClears(t *testing.T) {
	cfg, ready := waitReady(t)
	requests := make(chan string, 4)
	answers := []bool{true, false, true}
	cli, done := startPathsClient(t, 1, cfg, nil, nil, func(stream controllerStream) error {
		for _, acc := range answers {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			requests <- msg.GetSetHomeRelay().GetRelayId()
			if err := stream.Send(homeRelayAnswer(acc)); err != nil {
				return err
			}
		}
		<-stream.Context().Done()
		return nil
	})
	if got := receive(t, ready, "OnStream(true)"); !got {
		t.Fatal("first OnStream event was false, want true")
	}

	for i, tc := range []struct {
		relayID string
		want    bool
	}{
		{testPathRelayID, true},
		{testPathRelayID, false},
		{"", true},
	} {
		got, err := cli.SetHomeRelay(t.Context(), tc.relayID)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if got != tc.want {
			t.Fatalf("call %d: accepted = %v, want %v", i, got, tc.want)
		}
		if sent := receive(t, requests, "set_home_relay"); sent != tc.relayID {
			t.Fatalf("call %d: sent unexpected relay id", i)
		}
	}

	select {
	case err := <-done:
		t.Fatalf("stream ended unexpectedly: %v", err)
	default:
	}
}

// TestPaths_PublishCandidatesRoundTripAndClones proves candidate publication,
// empty clearing, and that mutating the caller's slice/struct cannot alter the sent message.
func TestPaths_PublishCandidatesRoundTripAndClones(t *testing.T) {
	cfg, ready := waitReady(t)
	requests := make(chan *controlv1.PublishCandidatesRequest, 4)
	cli, done := startPathsClient(t, 1, cfg, nil, nil, func(stream controllerStream) error {
		for _, count := range []uint32{2, 0} {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			requests <- msg.GetPublishCandidates()
			if err := stream.Send(candidatesAnswer(count)); err != nil {
				return err
			}
		}
		<-stream.Context().Done()
		return nil
	})
	if !receive(t, ready, "OnStream(true)") {
		t.Fatal("want OnStream(true)")
	}

	cands := []*controlv1.PublishedCandidate{
		testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE, "198.18.1.2:40000"),
		testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.3:51820"),
	}
	got, err := cli.PublishCandidates(t.Context(), cands)
	if err != nil {
		t.Fatalf("PublishCandidates: %v", err)
	}
	if got != 2 {
		t.Fatalf("accepted = %d, want 2", got)
	}
	req := receive(t, requests, "publish_candidates")
	if len(req.GetCandidates()) != 2 || req.Candidates[0].AddrPort != "198.18.1.2:40000" {
		t.Fatalf("unexpected candidates payload: %d entries", len(req.GetCandidates()))
	}

	got, err = cli.PublishCandidates(t.Context(), nil)
	if err != nil {
		t.Fatalf("empty PublishCandidates: %v", err)
	}
	if got != 0 {
		t.Fatalf("accepted = %d, want 0", got)
	}
	if len(receive(t, requests, "empty publish_candidates").GetCandidates()) != 0 {
		t.Fatal("expected empty candidate list")
	}

	// Deterministic clone check: mutate caller input while Send inspects the wire message.
	input := testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.2.3:12345")
	slice := []*controlv1.PublishedCandidate{input}
	var sess *pathsSession
	var observedAddr string
	var observedClass controlv1.CandidateClass
	fs := &fakePathStream{}
	fs.sendHook = func(msg *controlv1.AgentMessage) error {
		// Mutate caller slice and struct right before the message leaves.
		input.AddrPort = "198.18.9.9:9999"
		input.Class = controlv1.CandidateClass_CANDIDATE_CLASS_UNSPECIFIED
		slice[0] = nil
		gotCand := msg.GetPublishCandidates().GetCandidates()[0]
		observedAddr = gotCand.GetAddrPort()
		observedClass = gotCand.GetClass()
		go func() { _ = sess.handle(candidatesAnswer(1)) }()
		return nil
	}
	sess = newPathsSession(PathsConfig{}, fs, func(error) {})
	c := &Client{pathsSession: sess, now: func() time.Time { return time.Unix(100, 0) }}
	accepted, err := c.PublishCandidates(t.Context(), slice)
	if err != nil || accepted != 1 {
		t.Fatalf("clone test PublishCandidates = (%d, %v), want (1, nil)", accepted, err)
	}
	if observedAddr != "198.18.2.3:12345" || observedClass != controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL {
		t.Fatal("caller mutation leaked into the sent PublishCandidatesRequest")
	}

	select {
	case err := <-done:
		t.Fatalf("stream ended unexpectedly: %v", err)
	default:
	}
}

// TestPaths_IndependentInFlightSlotsAndOtherSessions proves each kind allows one
// open request independently of the other kind, of disco, and of relay tokens.
func TestPaths_IndependentInFlightSlotsAndOtherSessions(t *testing.T) {
	cfg, ready := waitReady(t)
	discoCfg := &DiscoConfig{PublicKey: [32]byte(bytes.Repeat([]byte{0x41}, 32))}
	homeSeen := make(chan struct{}, 1)
	candSeen := make(chan struct{}, 1)
	discoSeen := make(chan struct{}, 1)
	tokenSeen := make(chan struct{}, 1)
	releaseHome := make(chan struct{})
	releaseCand := make(chan struct{})
	releaseOthers := make(chan struct{})

	cli, done := startPathsClient(t, 1, cfg, discoCfg, nil, func(stream controllerStream) error {
		var wg sync.WaitGroup
		sendCh := make(chan *controlv1.ControllerMessage, 8)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for msg := range sendCh {
				if err := stream.Send(msg); err != nil {
					return
				}
			}
		}()
		var answers sync.WaitGroup
		stop := make(chan struct{})
		answer := func(release <-chan struct{}, msg *controlv1.ControllerMessage) {
			answers.Go(func() {
				select {
				case <-release:
					sendCh <- msg
				case <-stop:
				}
			})
		}
		defer func() {
			close(stop)
			answers.Wait() // An answer must not meet a closed channel.
			close(sendCh)
			wg.Wait()
		}()

		for {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			switch {
			case msg.GetSetDiscoKey() != nil:
				discoSeen <- struct{}{}
				answer(releaseOthers, keyAnswer(true))
			case msg.GetRelayTokenRequest() != nil:
				tokenSeen <- struct{}{}
				req := msg.GetRelayTokenRequest()
				answer(releaseOthers, &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_RelayTokenResponse{
					RelayTokenResponse: &controlv1.RelayTokenResponse{
						RequestId: req.GetRequestId(),
						RelayId:   req.GetRelayId(),
						Results: []*controlv1.RelayTokenResult{
							{DestNodeId: req.GetDestNodeIds()[0]},
						},
					},
				}})
			case msg.GetSetHomeRelay() != nil:
				homeSeen <- struct{}{}
				answer(releaseHome, homeRelayAnswer(true))
			case msg.GetPublishCandidates() != nil:
				candSeen <- struct{}{}
				answer(releaseCand, candidatesAnswer(1))
			}
		}
	})

	if !receive(t, ready, "OnStream(true)") {
		t.Fatal("want OnStream(true)")
	}
	receive(t, discoSeen, "set_disco_key")

	// Start a relay token request and keep both disco and relay token in flight.
	tokenDone := make(chan error, 1)
	go func() {
		_, err := cli.RequestRelayTokens(t.Context(), testPathRelayID, []string{testV11PeerA})
		tokenDone <- err
	}()
	receive(t, tokenSeen, "relay_token_request")

	// Home relay succeeds independently while disco and relay token are in flight.
	homeDone := make(chan error, 1)
	go func() {
		acc, err := cli.SetHomeRelay(t.Context(), testPathRelayID)
		if err == nil && !acc {
			err = errors.New("expected accepted=true")
		}
		homeDone <- err
	}()
	receive(t, homeSeen, "set_home_relay")

	// Second home relay fails immediately.
	if _, err := cli.SetHomeRelay(t.Context(), testPathRelayID); !errors.Is(err, ErrPathRequestInFlight) {
		t.Fatalf("second home relay while in flight = %v, want ErrPathRequestInFlight", err)
	}

	// Candidate publish succeeds independently while home relay, disco, and token are in flight.
	candDone := make(chan error, 1)
	go func() {
		n, err := cli.PublishCandidates(t.Context(), []*controlv1.PublishedCandidate{
			testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820"),
		})
		if err == nil && n != 1 {
			err = errors.New("expected accepted=1")
		}
		candDone <- err
	}()
	receive(t, candSeen, "publish_candidates")

	// Second candidate publish fails immediately.
	if _, err := cli.PublishCandidates(t.Context(), nil); !errors.Is(err, ErrPathRequestInFlight) {
		t.Fatalf("second candidates while in flight = %v, want ErrPathRequestInFlight", err)
	}

	close(releaseHome)
	close(releaseCand)
	close(releaseOthers)

	if err := receive(t, homeDone, "home relay done"); err != nil {
		t.Fatalf("home relay failed: %v", err)
	}
	if err := receive(t, candDone, "candidates done"); err != nil {
		t.Fatalf("candidates failed: %v", err)
	}
	if err := receive(t, tokenDone, "token done"); err != nil {
		t.Fatalf("token request failed: %v", err)
	}

	select {
	case err := <-done:
		t.Fatalf("stream ended unexpectedly: %v", err)
	default:
	}
}

// TestPaths_CanceledWaitKeepsSlotAndConsumesLateAnswer proves that canceling ctx
// leaves the slot occupied, consumes the late answer silently without closing the
// stream, and frees the slot for the next request of that kind.
func TestPaths_CanceledWaitKeepsSlotAndConsumesLateAnswer(t *testing.T) {
	t.Run("home_relay", func(t *testing.T) {
		cfg, ready := waitReady(t)
		firstSeen := make(chan struct{})
		releaseFirst := make(chan struct{})
		secondSeen := make(chan struct{})
		deltaSeen := make(chan struct{}, 1)
		url, pool := startPathsServer(t, func(stream controllerStream) error {
			if err := doHandshakeAndSubscribe(stream, 1); err != nil {
				return err
			}
			if err := stream.Send(&controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(1, 1, nil, [32]byte{1})},
			}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			close(firstSeen)
			<-releaseFirst
			if err := stream.Send(homeRelayAnswer(true)); err != nil {
				return err
			}
			// Follow with a netmap delta on the same stream: once HandleNetmap
			// receives it, the receive loop has already processed the late answer.
			if err := stream.Send(&controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_Netmap{Netmap: testDeltaEnvelope(1, 1, 2)},
			}); err != nil {
				return err
			}
			if _, err := stream.Recv(); err != nil {
				return err
			}
			close(secondSeen)
			if err := stream.Send(homeRelayAnswer(false)); err != nil {
				return err
			}
			<-stream.Context().Done()
			return nil
		})
		handler := &signalNetmapHandler{onEnv: func(env *controlv1.NetmapEnvelope) {
			if env.GetDelta() != nil {
				deltaSeen <- struct{}{}
			}
		}}
		cli, err := NewClient(ClientConfig{
			ControllerURL: url,
			RootCAs:       pool,
			Authenticator: stubAuthOK{},
			NetmapHandler: handler,
			Paths:         cfg,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctxRun, cancelRun := context.WithTimeout(context.Background(), 10*time.Second)
		done := make(chan error, 1)
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			_, err := cli.dialAndRunOnce(ctxRun)
			done <- err
		}()
		t.Cleanup(func() {
			cancelRun()
			<-finished
		})

		if !receive(t, ready, "OnStream(true)") {
			t.Fatal("want OnStream(true)")
		}

		ctx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() {
			_, err := cli.SetHomeRelay(ctx, testPathRelayID)
			errCh <- err
		}()
		receive(t, firstSeen, "first set_home_relay")
		cancel()
		if err := receive(t, errCh, "canceled SetHomeRelay"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled SetHomeRelay = %v, want context.Canceled", err)
		}

		// Slot must still be held until the late answer arrives.
		if _, err := cli.SetHomeRelay(t.Context(), testPathRelayID); !errors.Is(err, ErrPathRequestInFlight) {
			t.Fatalf("call during late answer = %v, want ErrPathRequestInFlight", err)
		}

		// Release the late answer and wait deterministically for the FIFO delta barrier.
		close(releaseFirst)
		receive(t, deltaSeen, "barrier delta after late answer")

		select {
		case err := <-done:
			t.Fatalf("stream closed after late answer: %v", err)
		default:
		}

		accepted, err := cli.SetHomeRelay(t.Context(), "")
		if err != nil {
			t.Fatalf("SetHomeRelay after late answer = %v", err)
		}
		if accepted {
			t.Fatal("accepted = true, want false")
		}
		receive(t, secondSeen, "second set_home_relay")
	})

	t.Run("candidates", func(t *testing.T) {
		fs := &fakePathStream{}
		sess := newPathsSession(PathsConfig{}, fs, func(error) {})
		c := &Client{pathsSession: sess, now: func() time.Time { return time.Unix(200, 0) }}
		ctx, cancel := context.WithCancel(t.Context())
		firstSent := make(chan struct{})
		fs.sendHook = func(*controlv1.AgentMessage) error {
			select {
			case <-firstSent:
			default:
				close(firstSent)
			}
			return nil
		}
		errCh := make(chan error, 1)
		go func() {
			_, err := c.PublishCandidates(ctx, []*controlv1.PublishedCandidate{
				testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820"),
			})
			errCh <- err
		}()
		receive(t, firstSent, "first send")
		cancel()
		if err := receive(t, errCh, "canceled PublishCandidates"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled PublishCandidates = %v, want context.Canceled", err)
		}
		if _, err := c.PublishCandidates(t.Context(), nil); !errors.Is(err, ErrPathRequestInFlight) {
			t.Fatalf("call before late answer = %v, want ErrPathRequestInFlight", err)
		}
		// Late valid answer frees the slot silently.
		if err := sess.handle(candidatesAnswer(1)); err != nil {
			t.Fatalf("late answer returned error: %v", err)
		}
		fs.sendHook = func(*controlv1.AgentMessage) error {
			go func() { _ = sess.handle(candidatesAnswer(0)) }()
			return nil
		}
		n, err := c.PublishCandidates(t.Context(), nil)
		if err != nil || n != 0 {
			t.Fatalf("PublishCandidates after late answer = (%d, %v), want (0, nil)", n, err)
		}
	})
}

// TestPaths_RateLimitsRolling65sWindow proves the independent 10/65s home relay
// and 6/65s candidate budgets with a fake clock and verifies nothing is sent past the limit.
func TestPaths_RateLimitsRolling65sWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	fs := &fakePathStream{}
	sess := newPathsSession(PathsConfig{}, fs, func(error) {})
	c := &Client{
		pathsSession: sess,
		now:          func() time.Time { return now },
	}
	fs.sendHook = func(msg *controlv1.AgentMessage) error {
		switch {
		case msg.GetSetHomeRelay() != nil:
			go func() { _ = sess.handle(homeRelayAnswer(true)) }()
		case msg.GetPublishCandidates() != nil:
			go func() { _ = sess.handle(candidatesAnswer(0)) }()
		}
		return nil
	}

	for i := range homeRelayMaxPerWindow {
		if _, err := c.SetHomeRelay(t.Context(), testPathRelayID); err != nil {
			t.Fatalf("home relay %d: %v", i, err)
		}
	}
	sentBefore := fs.sentCount()
	if _, err := c.SetHomeRelay(t.Context(), testPathRelayID); !errors.Is(err, ErrPathRateLimit) {
		t.Fatalf("11th home relay = %v, want ErrPathRateLimit", err)
	}
	if fs.sentCount() != sentBefore {
		t.Fatal("rate-limited home relay request was sent")
	}

	// Candidate budget is completely independent.
	for i := range candidatesMaxPerWindow {
		if _, err := c.PublishCandidates(t.Context(), nil); err != nil {
			t.Fatalf("candidates %d: %v", i, err)
		}
	}
	sentBefore = fs.sentCount()
	if _, err := c.PublishCandidates(t.Context(), nil); !errors.Is(err, ErrPathRateLimit) {
		t.Fatalf("7th candidates = %v, want ErrPathRateLimit", err)
	}
	if fs.sentCount() != sentBefore {
		t.Fatal("rate-limited candidates request was sent")
	}

	// At 64s (after controller's 60s, before client's 65s) both remain blocked.
	now = now.Add(64 * time.Second)
	if _, err := c.SetHomeRelay(t.Context(), testPathRelayID); !errors.Is(err, ErrPathRateLimit) {
		t.Fatalf("home relay at 64s = %v, want ErrPathRateLimit", err)
	}
	if _, err := c.PublishCandidates(t.Context(), nil); !errors.Is(err, ErrPathRateLimit) {
		t.Fatalf("candidates at 64s = %v, want ErrPathRateLimit", err)
	}

	// At 65s both budgets roll open again.
	now = now.Add(time.Second)
	if _, err := c.SetHomeRelay(t.Context(), testPathRelayID); err != nil {
		t.Fatalf("home relay at 65s: %v", err)
	}
	if _, err := c.PublishCandidates(t.Context(), nil); err != nil {
		t.Fatalf("candidates at 65s: %v", err)
	}
}

// TestPaths_ValidationErrorsNotCounted proves invalid requests return
// ErrInvalidPathRequest, send nothing, and consume no rate-limit budget.
func TestPaths_ValidationErrorsNotCounted(t *testing.T) {
	now := time.Unix(2000, 0)
	fs := &fakePathStream{}
	sess := newPathsSession(PathsConfig{}, fs, func(error) {})
	c := &Client{pathsSession: sess, now: func() time.Time { return now }}
	fs.sendHook = func(msg *controlv1.AgentMessage) error {
		switch {
		case msg.GetSetHomeRelay() != nil:
			go func() { _ = sess.handle(homeRelayAnswer(true)) }()
		case msg.GetPublishCandidates() != nil:
			n := uint32(len(msg.GetPublishCandidates().GetCandidates())) // #nosec G115 -- test sends <= 8
			go func() { _ = sess.handle(candidatesAnswer(n)) }()
		}
		return nil
	}

	// Nil context is rejected.
	var nilCtx context.Context
	if _, err := c.SetHomeRelay(nilCtx, testPathRelayID); !errors.Is(err, ErrInvalidPathRequest) {
		t.Fatalf("nil ctx SetHomeRelay = %v, want ErrInvalidPathRequest", err)
	}
	if _, err := c.PublishCandidates(nilCtx, nil); !errors.Is(err, ErrInvalidPathRequest) {
		t.Fatalf("nil ctx PublishCandidates = %v, want ErrInvalidPathRequest", err)
	}

	for _, bad := range []string{"not-a-uuid", "11111111-1111-4111-8111-11111111111A", "  "} {
		if _, err := c.SetHomeRelay(t.Context(), bad); !errors.Is(err, ErrInvalidPathRequest) {
			t.Fatalf("invalid relay id = %v, want ErrInvalidPathRequest", err)
		}
	}

	tooMany := make([]*controlv1.PublishedCandidate, controlproto.MaxCandidatesPerPeer+1)
	for i := range tooMany {
		tooMany[i] = testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820")
	}
	for _, bad := range [][]*controlv1.PublishedCandidate{
		{nil},
		{testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_UNSPECIFIED, "198.18.1.2:51820")},
		{testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "not-an-addr")},
		{
			testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820"),
			testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE, "198.18.1.2:51820"),
		},
		tooMany,
	} {
		if _, err := c.PublishCandidates(t.Context(), bad); !errors.Is(err, ErrInvalidPathRequest) {
			t.Fatalf("invalid candidates = %v, want ErrInvalidPathRequest", err)
		}
	}

	if fs.sentCount() != 0 {
		t.Fatalf("invalid requests sent %d messages, want 0", fs.sentCount())
	}

	// Full budgets must still be available.
	for i := range homeRelayMaxPerWindow {
		if _, err := c.SetHomeRelay(t.Context(), testPathRelayID); err != nil {
			t.Fatalf("home relay %d after invalid calls: %v", i, err)
		}
	}
	for i := range candidatesMaxPerWindow {
		if _, err := c.PublishCandidates(t.Context(), nil); err != nil {
			t.Fatalf("candidates %d after invalid calls: %v", i, err)
		}
	}
}

// TestPaths_ProtocolViolationsEndStream covers unsolicited answers, duplicate
// answers, accepted_count > sent (including for canceled requests), pre-snapshot
// answers on 1.1, and path answers on 1.0 streams.
func TestPaths_ProtocolViolationsEndStream(t *testing.T) {
	hold := func(msgs ...*controlv1.ControllerMessage) func(controllerStream) error {
		return func(stream controllerStream) error {
			for _, msg := range msgs {
				if err := stream.Send(msg); err != nil {
					return err
				}
			}
			<-stream.Context().Done()
			return nil
		}
	}

	t.Run("unsolicited_home_relay", func(t *testing.T) {
		cfg, ready := waitReady(t)
		_, done := startPathsClient(t, 1, cfg, nil, nil, hold(homeRelayAnswer(true)))
		if !receive(t, ready, "OnStream(true)") {
			t.Fatal("want true")
		}
		if err := receive(t, done, "stream end"); !errors.Is(err, errUnexpectedPathMessage) {
			t.Fatalf("ended with %v, want errUnexpectedPathMessage", err)
		}
		if receive(t, ready, "OnStream(false)") {
			t.Fatal("want false")
		}
	})

	t.Run("unsolicited_candidates", func(t *testing.T) {
		cfg, ready := waitReady(t)
		_, done := startPathsClient(t, 1, cfg, nil, nil, hold(candidatesAnswer(0)))
		if !receive(t, ready, "OnStream(true)") {
			t.Fatal("want true")
		}
		if err := receive(t, done, "stream end"); !errors.Is(err, errUnexpectedPathMessage) {
			t.Fatalf("ended with %v, want errUnexpectedPathMessage", err)
		}
		if receive(t, ready, "OnStream(false)") {
			t.Fatal("want false")
		}
	})

	t.Run("home_relay_answered_twice", func(t *testing.T) {
		cfg, ready := waitReady(t)
		cli, done := startPathsClient(t, 1, cfg, nil, nil, func(stream controllerStream) error {
			if _, err := stream.Recv(); err != nil {
				return err
			}
			return hold(homeRelayAnswer(true), homeRelayAnswer(true))(stream)
		})
		if !receive(t, ready, "OnStream(true)") {
			t.Fatal("want true")
		}
		_, _ = cli.SetHomeRelay(t.Context(), testPathRelayID)
		if err := receive(t, done, "stream end"); !errors.Is(err, errUnexpectedPathMessage) {
			t.Fatalf("ended with %v, want errUnexpectedPathMessage", err)
		}
		if receive(t, ready, "OnStream(false)") {
			t.Fatal("want false")
		}
	})

	t.Run("accepted_count_exceeds_sent", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			sent     []*controlv1.PublishedCandidate
			returned uint32
		}{
			{"empty_sent_one_accepted", nil, 1},
			{"one_sent_two_accepted", []*controlv1.PublishedCandidate{
				testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820"),
			}, 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, ready := waitReady(t)
				cli, done := startPathsClient(t, 1, cfg, nil, nil, func(stream controllerStream) error {
					if _, err := stream.Recv(); err != nil {
						return err
					}
					return hold(candidatesAnswer(tc.returned))(stream)
				})
				if !receive(t, ready, "OnStream(true)") {
					t.Fatal("want true")
				}
				if _, err := cli.PublishCandidates(t.Context(), tc.sent); !errors.Is(err, ErrPathsUnavailable) {
					t.Fatalf("PublishCandidates = %v, want ErrPathsUnavailable", err)
				}
				if err := receive(t, done, "stream end"); !errors.Is(err, errUnexpectedPathMessage) {
					t.Fatalf("ended with %v, want errUnexpectedPathMessage", err)
				}
				if receive(t, ready, "OnStream(false)") {
					t.Fatal("want false")
				}
			})
		}
	})

	t.Run("accepted_count_exceeds_sent_on_canceled_request", func(t *testing.T) {
		fs := &fakePathStream{}
		sess := newPathsSession(PathsConfig{}, fs, func(error) {})
		c := &Client{pathsSession: sess, now: func() time.Time { return time.Unix(300, 0) }}
		ctx, cancel := context.WithCancel(t.Context())
		sent := make(chan struct{})
		fs.sendHook = func(*controlv1.AgentMessage) error {
			close(sent)
			return nil
		}
		errCh := make(chan error, 1)
		go func() {
			_, err := c.PublishCandidates(ctx, []*controlv1.PublishedCandidate{
				testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820"),
			})
			errCh <- err
		}()
		receive(t, sent, "send")
		cancel()
		_ = receive(t, errCh, "cancel return")
		if err := sess.handle(candidatesAnswer(2)); !errors.Is(err, errUnexpectedPathMessage) {
			t.Fatalf("late oversized accepted_count = %v, want errUnexpectedPathMessage", err)
		}
	})

	t.Run("before_first_snapshot", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			msg  *controlv1.ControllerMessage
		}{
			{"home_relay", homeRelayAnswer(true)},
			{"candidates", candidatesAnswer(0)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, ready := waitReady(t)
				_, done := startPathsClient(t, 1, cfg, nil, hold(tc.msg), func(controllerStream) error { return nil })
				if err := receive(t, done, "stream end"); !errors.Is(err, errUnexpectedPathMessage) {
					t.Fatalf("ended with %v, want errUnexpectedPathMessage", err)
				}
				select {
				case v := <-ready:
					t.Fatalf("unexpected OnStream(%v) before snapshot", v)
				default:
				}
			})
		}
	})

	t.Run("on_protocol_10", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			msg  *controlv1.ControllerMessage
		}{
			{"home_relay", homeRelayAnswer(true)},
			{"candidates", candidatesAnswer(0)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, ready := waitReady(t)
				_, done := startPathsClient(t, 0, cfg, nil, nil, hold(tc.msg))
				if err := receive(t, done, "stream end"); err == nil {
					t.Fatal("expected protocol 1.0 stream to close on path response")
				}
				select {
				case v := <-ready:
					t.Fatalf("unexpected OnStream(%v) on 1.0", v)
				default:
				}
			})
		}
	})
}

// TestPaths_Protocol10Unavailable proves 1.0 streams never call OnStream and
// refuse both calls with ErrPathsUnavailable.
func TestPaths_Protocol10Unavailable(t *testing.T) {
	cfg, ready := waitReady(t)
	entered := make(chan struct{})
	cli, done := startPathsClient(t, 0, cfg, nil, nil, func(stream controllerStream) error {
		close(entered)
		<-stream.Context().Done()
		return nil
	})
	receive(t, entered, "snapshot sent")
	if _, err := cli.SetHomeRelay(t.Context(), testPathRelayID); !errors.Is(err, ErrPathsUnavailable) {
		t.Fatalf("SetHomeRelay on 1.0 = %v, want ErrPathsUnavailable", err)
	}
	if _, err := cli.PublishCandidates(t.Context(), nil); !errors.Is(err, ErrPathsUnavailable) {
		t.Fatalf("PublishCandidates on 1.0 = %v, want ErrPathsUnavailable", err)
	}
	select {
	case v := <-ready:
		t.Fatalf("unexpected OnStream(%v) on 1.0", v)
	default:
	}
	select {
	case err := <-done:
		t.Fatalf("stream ended unexpectedly: %v", err)
	default:
	}
}

// TestPaths_StreamEndAndRunCancelWakeAllWaitersAndPairOnStream proves OnStream
// emits exact true/false pairs over reconnect and cancel, and wakes every waiter.
func TestPaths_StreamEndAndRunCancelWakeAllWaitersAndPairOnStream(t *testing.T) {
	var streamNum atomic.Int32
	firstHomeSeen := make(chan struct{})
	firstCandSeen := make(chan struct{})
	secondHomeSeen := make(chan struct{})
	secondCandSeen := make(chan struct{})

	url, pool := startPathsServer(t, func(stream controllerStream) error {
		n := streamNum.Add(1)
		if err := doHandshakeAndSubscribe(stream, 1); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(1, 1, nil, [32]byte{1})},
		}); err != nil {
			return err
		}
		var homeSeen, candSeen chan struct{}
		if n == 1 {
			homeSeen, candSeen = firstHomeSeen, firstCandSeen
		} else {
			homeSeen, candSeen = secondHomeSeen, secondCandSeen
		}
		sawHome, sawCand := false, false
		for !sawHome || !sawCand {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			switch {
			case msg.GetSetHomeRelay() != nil:
				sawHome = true
				close(homeSeen)
			case msg.GetPublishCandidates() != nil:
				sawCand = true
				close(candSeen)
			}
		}
		if n == 1 {
			return errors.New("drop first stream")
		}
		<-stream.Context().Done()
		return nil
	})

	events := make(chan bool, 16)
	cli, err := NewClient(ClientConfig{
		ControllerURL: url,
		RootCAs:       pool,
		Authenticator: stubAuthOK{},
		NetmapHandler: &captureNetmapHandler{},
		Paths:         &PathsConfig{OnStream: func(ready bool) { events <- ready }},
		WaitBackoff:   func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, cancelRun := context.WithCancel(t.Context())
	runDone := make(chan error, 1)
	go func() { runDone <- cli.Run(runCtx) }()

	// Stream 1 ready -> both calls block -> stream drops -> both return ErrPathsUnavailable.
	if !receive(t, events, "stream 1 true") {
		t.Fatal("want true for stream 1")
	}
	w1 := make(chan error, 1)
	w2 := make(chan error, 1)
	go func() { _, err := cli.SetHomeRelay(t.Context(), testPathRelayID); w1 <- err }()
	go func() { _, err := cli.PublishCandidates(t.Context(), nil); w2 <- err }()
	receive(t, firstHomeSeen, "stream 1 home relay")
	receive(t, firstCandSeen, "stream 1 candidates")
	if err := receive(t, w1, "stream 1 home waiter"); !errors.Is(err, ErrPathsUnavailable) {
		t.Fatalf("stream 1 home waiter = %v, want ErrPathsUnavailable", err)
	}
	if err := receive(t, w2, "stream 1 cand waiter"); !errors.Is(err, ErrPathsUnavailable) {
		t.Fatalf("stream 1 cand waiter = %v, want ErrPathsUnavailable", err)
	}
	if receive(t, events, "stream 1 false") {
		t.Fatal("want false for stream 1")
	}

	// Stream 2 ready -> both calls block -> Client.Run cancelled -> both wake, false emitted.
	if !receive(t, events, "stream 2 true") {
		t.Fatal("want true for stream 2")
	}
	w3 := make(chan error, 1)
	w4 := make(chan error, 1)
	go func() { _, err := cli.SetHomeRelay(t.Context(), testPathRelayID); w3 <- err }()
	go func() { _, err := cli.PublishCandidates(t.Context(), nil); w4 <- err }()
	receive(t, secondHomeSeen, "stream 2 home relay")
	receive(t, secondCandSeen, "stream 2 candidates")
	cancelRun()
	if err := receive(t, w3, "stream 2 home waiter"); !errors.Is(err, ErrPathsUnavailable) {
		t.Fatalf("stream 2 home waiter = %v, want ErrPathsUnavailable", err)
	}
	if err := receive(t, w4, "stream 2 cand waiter"); !errors.Is(err, ErrPathsUnavailable) {
		t.Fatalf("stream 2 cand waiter = %v, want ErrPathsUnavailable", err)
	}
	if receive(t, events, "stream 2 false") {
		t.Fatal("want false for stream 2")
	}
	if err := receive(t, runDone, "Run return"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	select {
	case v := <-events:
		t.Fatalf("unexpected trailing OnStream(%v)", v)
	default:
	}
}

// TestPaths_CloseAndWaitJoinsSendBeforeFalse proves OnStream(false) is not
// invoked until every in-flight Send returns, and no callback runs under a lock.
func TestPaths_CloseAndWaitJoinsSendBeforeFalse(t *testing.T) {
	sendEntered := make(chan struct{})
	releaseSend := make(chan struct{})
	falseCalled := make(chan struct{})
	var sendExited atomic.Bool

	fs := &fakePathStream{}
	fs.sendHook = func(*controlv1.AgentMessage) error {
		close(sendEntered)
		<-releaseSend
		sendExited.Store(true)
		return errors.New("canceled")
	}
	var sess *pathsSession
	sess = newPathsSession(PathsConfig{OnStream: func(ready bool) {
		if !ready {
			if !sendExited.Load() {
				t.Error("OnStream(false) fired while Send was still active")
			}
			// Verify no mutex is held when OnStream(false) runs.
			if !sess.mu.TryLock() {
				t.Error("OnStream(false) fired while the session lock was held")
			} else {
				sess.mu.Unlock()
			}
			close(falseCalled)
		}
	}}, fs, func(error) {})
	sess.notifyReady()

	c := &Client{pathsSession: sess, now: func() time.Time { return time.Unix(500, 0) }}
	callDone := make(chan error, 1)
	go func() {
		_, err := c.SetHomeRelay(t.Context(), testPathRelayID)
		callDone <- err
	}()
	receive(t, sendEntered, "send entered")

	closeDone := make(chan struct{})
	go func() {
		sess.closeAndWait()
		close(closeDone)
	}()

	// Before send exits, closeAndWait must not invoke OnStream(false).
	select {
	case <-falseCalled:
		t.Fatal("OnStream(false) fired while Send was still active")
	default:
	}

	close(releaseSend)
	if err := receive(t, callDone, "call done"); !errors.Is(err, ErrPathsUnavailable) {
		t.Fatalf("call = %v, want ErrPathsUnavailable", err)
	}
	receive(t, falseCalled, "OnStream(false)")
	receive(t, closeDone, "closeAndWait done")
}

// TestPaths_ConcurrentCallsRaceFree hammers both request kinds concurrently under
// -race, verifying no panics, deadlocks, or data races.
func TestPaths_ConcurrentCallsRaceFree(t *testing.T) {
	cfg, ready := waitReady(t)
	cli, _ := startPathsClient(t, 1, cfg, nil, nil, func(stream controllerStream) error {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			switch {
			case msg.GetSetHomeRelay() != nil:
				if err := stream.Send(homeRelayAnswer(true)); err != nil {
					return err
				}
			case msg.GetPublishCandidates() != nil:
				n := uint32(len(msg.GetPublishCandidates().GetCandidates())) // #nosec G115 -- <= 8
				if err := stream.Send(candidatesAnswer(n)); err != nil {
					return err
				}
			}
		}
	})
	if !receive(t, ready, "OnStream(true)") {
		t.Fatal("want true")
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				var err error
				if (id+i)%2 == 0 {
					_, err = cli.SetHomeRelay(t.Context(), testPathRelayID)
				} else {
					_, err = cli.PublishCandidates(t.Context(), []*controlv1.PublishedCandidate{
						testCandidate(controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL, "198.18.1.2:51820"),
					})
				}
				if err != nil && !errors.Is(err, ErrPathRequestInFlight) && !errors.Is(err, ErrPathRateLimit) {
					t.Errorf("unexpected error: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()
}
