package challenge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stubEnrollRepo struct {
	store.Repository
	enrollFn func(ctx context.Context, params store.EnrollNodeParams) (*store.EnrollResult, error)
	getPubFn func(ctx context.Context, machinePubKey [32]byte) (*store.NodeRecord, error)
}

func (s *stubEnrollRepo) EnrollNode(ctx context.Context, params store.EnrollNodeParams) (*store.EnrollResult, error) {
	if s.enrollFn != nil {
		return s.enrollFn(ctx, params)
	}
	return s.Repository.EnrollNode(ctx, params)
}

func (s *stubEnrollRepo) GetNodeByMachinePubKey(ctx context.Context, machinePubKey [32]byte) (*store.NodeRecord, error) {
	if s.getPubFn != nil {
		return s.getPubFn(ctx, machinePubKey)
	}
	return s.Repository.GetNodeByMachinePubKey(ctx, machinePubKey)
}

func TestCompat_VersionNegotiationAndBounds(t *testing.T) {
	ctx := context.Background()
	s, netID, pep, clk, h := setupHandlerFixture(t)
	keyWire := createTestPreAuthKey(t, s, netID, pep, true, clk.Now().UTC().Unix()+3600)

	mPub, mPriv := testEd25519Key(t)
	wgPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wgPub [32]byte
	copy(wgPub[:], wgPriv.PublicKey().Bytes())

	unsupportedVersions := []controlproto.ProtocolVersion{
		{Major: 0, Minor: 0},
		{Major: 0, Minor: 1},
		{Major: 1, Minor: 1},
		{Major: 2, Minor: 0},
	}

	for _, ver := range unsupportedVersions {
		if _, err := h.Ledger().Issue(IssueInput{
			StreamID:        1,
			MachinePubKey:   mPub,
			Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkID:       netID.String(),
			SelectedVersion: ver,
		}); !errors.Is(err, controlproto.ErrUnsupportedVersion) {
			t.Fatalf("Ledger.Issue(%+v) err = %v, want ErrUnsupportedVersion", ver, err)
		}

		if _, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
			StreamID:        1,
			SelectedVersion: ver,
			Request: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: mPub[:],
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
			},
		}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("IssueChallenge(%+v) err = %v, want FailedPrecondition", ver, err)
		}
	}

	if got := h.Ledger().Metrics(); got.ActiveEntries != 0 || got.IssuedTotal != 0 {
		t.Fatalf("unsupported versions mutated ledger state: %+v", got)
	}

	// Issue valid v1.0 ENROLL challenge and verifySelectedMajor/Minor are propagated cleanly.
	ch, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        10,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        netID.String(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(1.0): %v", err)
	}
	if ch.GetSelectedMajor() != 1 || ch.GetSelectedMinor() != 0 {
		t.Fatalf("MachineChallenge selected version = %d.%d, want 1.0", ch.GetSelectedMajor(), ch.GetSelectedMinor())
	}

	// Independently build the ADR-054 ENROLL transcript bytes without calling BuildChallengeTranscript.
	var wantTranscript []byte
	wantTranscript = append(wantTranscript, []byte("zedhub.control.v1/machine-challenge/v1")...)
	wantTranscript = append(wantTranscript, ch.GetNonce()...)
	wantTranscript = append(wantTranscript, ch.GetAttemptId()...)
	wantTranscript = append(wantTranscript, mPub[:]...)
	wantTranscript = append(wantTranscript, ch.GetControllerBootEpoch()...)
	wantTranscript = binary.BigEndian.AppendUint16(wantTranscript, uint16(len(ch.GetControllerId())))
	wantTranscript = append(wantTranscript, []byte(ch.GetControllerId())...)
	wantTranscript = binary.BigEndian.AppendUint16(wantTranscript, uint16(4+len(netID.String())))
	wantTranscript = binary.BigEndian.AppendUint16(wantTranscript, uint16(len(netID.String())))
	wantTranscript = append(wantTranscript, []byte(netID.String())...)
	wantTranscript = binary.BigEndian.AppendUint16(wantTranscript, 0)
	wantTranscript = binary.BigEndian.AppendUint32(wantTranscript, 2) // ENROLL
	wantTranscript = binary.BigEndian.AppendUint32(wantTranscript, 1) // major
	wantTranscript = binary.BigEndian.AppendUint32(wantTranscript, 0) // minor
	sig := ed25519.Sign(mPriv, wantTranscript)

	// Unsupported stream SelectedVersion or unsupported proof version must fail closed before enrollment.
	for _, ver := range unsupportedVersions {
		if _, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
			StreamID:        10,
			SelectedVersion: ver,
			Enroll: &controlv1.EnrollRequest{
				Proof: &controlv1.ProveMachineChallengeRequest{
					AttemptId:        ch.GetAttemptId(),
					MachinePublicKey: mPub[:],
					Signature:        sig,
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        netID.String(),
					SelectedMajor:    1,
					SelectedMinor:    0,
				},
				PreauthKey:    []byte(keyWire),
				NodePublicKey: wgPub[:],
				ClientOpId:    []byte("op-ver-stream"),
			},
		}, nil); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("VerifyAndEnroll(stream %+v) err = %v, want FailedPrecondition", ver, err)
		}

		if _, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
			StreamID:        10,
			SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
			Enroll: &controlv1.EnrollRequest{
				Proof: &controlv1.ProveMachineChallengeRequest{
					AttemptId:        ch.GetAttemptId(),
					MachinePublicKey: mPub[:],
					Signature:        sig,
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        netID.String(),
					SelectedMajor:    ver.Major,
					SelectedMinor:    ver.Minor,
				},
				PreauthKey:    []byte(keyWire),
				NodePublicKey: wgPub[:],
				ClientOpId:    []byte("op-ver-proof"),
			},
		}, nil); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("VerifyAndEnroll(proof %+v) err = %v, want InvalidArgument", ver, err)
		}
	}

	// Optional P2 disco_public_key slot (32 bytes) is accepted when valid, invalid length rejected.
	discoPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	discoPub := discoPriv.PublicKey().Bytes()

	if _, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        10,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        ch.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sig,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
			PreauthKey:     []byte(keyWire),
			NodePublicKey:  wgPub[:],
			DiscoPublicKey: []byte{0x01, 0x02},
			ClientOpId:     []byte("op-bad-disco"),
		},
	}, nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("VerifyAndEnroll(bad disco len) err = %v, want InvalidArgument", err)
	}

	// Valid ENROLL with optional 32-byte disco_public_key succeeds using the same still-pending v1.0 attempt.
	res, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
		StreamID:        10,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        ch.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sig,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        netID.String(),
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
			PreauthKey:     []byte(keyWire),
			NodePublicKey:  wgPub[:],
			DiscoPublicKey: discoPub,
			ClientOpId:     []byte("op-disco-ok"),
		},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyAndEnroll(with disco) failed: %v", err)
	}
	if res.Session.SelectedVersion != (controlproto.ProtocolVersion{Major: 1, Minor: 0}) {
		t.Fatalf("Session.SelectedVersion = %+v, want 1.0", res.Session.SelectedVersion)
	}
	stored, err := s.GetNodeByMachinePubKey(ctx, mPub)
	if err != nil {
		t.Fatalf("GetNodeByMachinePubKey: %v", err)
	}
	if stored.ActiveKey.DiscoPubKey == nil || !bytes.Equal(stored.ActiveKey.DiscoPubKey[:], discoPub) {
		t.Fatalf("stored DiscoPubKey = %v, want %x", stored.ActiveKey.DiscoPubKey, discoPub)
	}

	// VerifyAndConsumeProof also rejects unsupported stream and proof versions fail-closed.
	nodeIDStr := res.Self.GetNodeId()
	chAuth, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        11,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeIDStr,
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(auth): %v", err)
	}
	sigAuth := signTranscriptFromChallenge(t, mPriv, mPub, chAuth, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), nodeIDStr)
	for _, ver := range unsupportedVersions {
		if _, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
			StreamID:        11,
			SelectedVersion: ver,
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chAuth.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sigAuth,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        netID.String(),
				NodeId:           nodeIDStr,
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
		}, nil); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("VerifyAndConsumeProof(stream %+v) err = %v, want FailedPrecondition", ver, err)
		}
		if _, err := h.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
			StreamID:        11,
			SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        chAuth.GetAttemptId(),
				MachinePublicKey: mPub[:],
				Signature:        sigAuth,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        netID.String(),
				NodeId:           nodeIDStr,
				SelectedMajor:    ver.Major,
				SelectedMinor:    ver.Minor,
			},
		}, nil); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("VerifyAndConsumeProof(proof %+v) err = %v, want InvalidArgument", ver, err)
		}
	}
}

func TestCompat_VerifyAndEnrollRejectsNonActiveOrIncompatibleStoreResult(t *testing.T) {
	ctx := context.Background()
	s, netID, pep, clk, _ := setupHandlerFixture(t)
	keyWire := createTestPreAuthKey(t, s, netID, pep, true, clk.Now().UTC().Unix()+3600)

	mPub, mPriv := testEd25519Key(t)
	wgPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wgPub [32]byte
	copy(wgPub[:], wgPriv.PublicKey().Bytes())

	nodeID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	otherNetID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := clk.Now().UTC().Unix()

	baseRecord := func() store.NodeRecord {
		return store.NodeRecord{
			Node: store.Node{
				NodeID:        nodeID,
				NetworkID:     netID,
				MachinePubKey: mPub,
				State:         store.NodeStateActive,
				Name:          defaultNodeName(mPub),
			},
			ActiveKey: store.NodePublicKey{
				NodeID:     nodeID,
				NetworkID:  netID,
				NodePubKey: wgPub,
				ExpiresAt:  nowUnix + 3600,
			},
			Allocation: store.AddressAllocation{
				NetworkID: netID,
				NodeID:    nodeID,
				IPv4:      [4]byte{100, 64, 80, 2},
				IPv6:      [16]byte{0xfd, 0x12, 0x34, 0x56, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
			},
		}
	}

	cases := []struct {
		name     string
		wantCode codes.Code
		fn       func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error)
	}{
		{
			name:     "nil result",
			wantCode: codes.Internal,
			fn: func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error) {
				return nil, nil
			},
		},
		{
			name:     "future unrecognized lifecycle state pending",
			wantCode: codes.PermissionDenied,
			fn: func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error) {
				rec := baseRecord()
				rec.Node.State = store.NodeState("pending")
				return &store.EnrollResult{Node: rec, Replayed: true}, nil
			},
		},
		{
			name:     "disabled node returned on retry",
			wantCode: codes.PermissionDenied,
			fn: func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error) {
				rec := baseRecord()
				rec.Node.State = store.NodeStateDisabled
				return &store.EnrollResult{Node: rec, Replayed: true}, nil
			},
		},
		{
			name:     "expired key returned on retry",
			wantCode: codes.PermissionDenied,
			fn: func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error) {
				rec := baseRecord()
				rec.ActiveKey.ExpiresAt = nowUnix
				return &store.EnrollResult{Node: rec, Replayed: true}, nil
			},
		},
		{
			name:     "network scope mismatch",
			wantCode: codes.PermissionDenied,
			fn: func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error) {
				rec := baseRecord()
				rec.Node.NetworkID = otherNetID
				return &store.EnrollResult{Node: rec, Replayed: true}, nil
			},
		},
		{
			name:     "node public key mismatch",
			wantCode: codes.PermissionDenied,
			fn: func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error) {
				rec := baseRecord()
				rec.ActiveKey.NodePubKey[0] ^= 0xff
				return &store.EnrollResult{Node: rec, Replayed: true}, nil
			},
		},
		{
			name:     "malformed self allocation rejected",
			wantCode: codes.Internal,
			fn: func(context.Context, store.EnrollNodeParams) (*store.EnrollResult, error) {
				rec := baseRecord()
				rec.Allocation.IPv4 = [4]byte{}
				rec.Allocation.IPv6 = [16]byte{}
				return &store.EnrollResult{Node: rec, Replayed: false}, nil
			},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubEnrollRepo{Repository: s, enrollFn: tc.fn}
			h, err := NewHandler(HandlerConfig{
				ControllerID: "ctrl.test",
				Repo:         stub,
				Pepper:       pep,
				MonoNow:      clk.Now,
				WallNow:      clk.Now,
			})
			if err != nil {
				t.Fatalf("NewHandler: %v", err)
			}
			ch, err := h.IssueChallenge(ctx, transport.IssueChallengeInput{
				StreamID:        uint64(i + 1),
				SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
				Request: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: mPub[:],
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        netID.String(),
				},
			})
			if err != nil {
				t.Fatalf("IssueChallenge: %v", err)
			}
			sig := signTranscriptFromChallenge(t, mPriv, mPub, ch, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, netID.String(), "")
			res, err := h.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
				StreamID:        uint64(i + 1),
				SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
				Enroll: &controlv1.EnrollRequest{
					Proof: &controlv1.ProveMachineChallengeRequest{
						AttemptId:        ch.GetAttemptId(),
						MachinePublicKey: mPub[:],
						Signature:        sig,
						Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
						NetworkId:        netID.String(),
						SelectedMajor:    1,
						SelectedMinor:    0,
					},
					PreauthKey:    []byte(keyWire),
					NodePublicKey: wgPub[:],
					ClientOpId:    []byte("op-compat"),
				},
			}, nil)
			if status.Code(err) != tc.wantCode {
				t.Fatalf("VerifyAndEnroll(%s) err = %v, want code %s", tc.name, err, tc.wantCode)
			}
			if res != nil {
				t.Fatalf("VerifyAndEnroll(%s) returned non-nil result %+v on failure", tc.name, res)
			}
			metrics := h.Metrics()
			if metrics.EnrollSucceeded != 0 || metrics.EnrollReplayed != 0 || metrics.EnrollRejected != 1 {
				t.Fatalf("unexpected metrics for %s: %+v", tc.name, metrics)
			}
		})
	}

	// VerifyAndConsumeProof also fails closed without panicking if repository returns (nil, nil).
	stubNilAuth := &stubEnrollRepo{
		Repository: s,
		getPubFn: func(context.Context, [32]byte) (*store.NodeRecord, error) {
			return nil, nil
		},
	}
	hAuth, err := NewHandler(HandlerConfig{
		ControllerID: "ctrl.test",
		Repo:         stubNilAuth,
		Pepper:       pep,
		MonoNow:      clk.Now,
		WallNow:      clk.Now,
	})
	if err != nil {
		t.Fatalf("NewHandler(nil auth): %v", err)
	}
	chAuth, err := hAuth.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        99,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: mPub[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeID.String(),
		},
	})
	if err != nil {
		t.Fatalf("IssueChallenge(nil auth): %v", err)
	}
	sigAuth := signTranscriptFromChallenge(t, mPriv, mPub, chAuth, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE, netID.String(), nodeID.String())
	if sess, err := hAuth.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
		StreamID:        99,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId:        chAuth.GetAttemptId(),
			MachinePublicKey: mPub[:],
			Signature:        sigAuth,
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        netID.String(),
			NodeId:           nodeID.String(),
			SelectedMajor:    1,
			SelectedMinor:    0,
		},
	}, nil); sess != nil || status.Code(err) != codes.Internal {
		t.Fatalf("VerifyAndConsumeProof(nil record) = (%+v, %v), want (nil, Internal)", sess, err)
	}
}
