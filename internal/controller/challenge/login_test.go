package challenge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/joincode"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const loginTestOrigin = "https://hub.example.test"

// loginDevice sends the same enrollment as often as a test wants.
type loginDevice struct {
	t       *testing.T
	h       *Handler
	netID   store.ID
	pub     [32]byte
	priv    ed25519.PrivateKey
	nodeKey [32]byte
	op      string
	stream  uint64
}

func newLoginDevice(t *testing.T, h *Handler, netID store.ID) *loginDevice {
	t.Helper()
	d := &loginDevice{t: t, h: h, netID: netID, op: "login-1"}
	d.pub, d.priv = testEd25519Key(t)
	if _, err := rand.Read(d.nodeKey[:]); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *loginDevice) enroll(minor uint32, key string, newCode bool, change func(*controlv1.EnrollRequest)) (*transport.EnrollAuthResult, error) {
	d.t.Helper()
	d.stream++
	ver := controlproto.ProtocolVersion{Major: 1, Minor: minor}
	const op = controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL
	ch, err := d.h.IssueChallenge(d.t.Context(), transport.IssueChallengeInput{
		StreamID: d.stream, SelectedVersion: ver,
		Request: &controlv1.IssueMachineChallengeRequest{MachinePublicKey: d.pub[:], Operation: op, NetworkId: d.netID.String()},
	})
	if err != nil {
		d.t.Fatal(err)
	}
	req := &controlv1.EnrollRequest{
		Proof: &controlv1.ProveMachineChallengeRequest{
			AttemptId: ch.GetAttemptId(), MachinePublicKey: d.pub[:], Operation: op, NetworkId: d.netID.String(),
			SelectedMajor: 1, SelectedMinor: minor,
			Signature: signTranscriptFromChallengeV(d.t, d.priv, d.pub, ch, op, d.netID.String(), ""),
		},
		PreauthKey: []byte(key), NodePublicKey: d.nodeKey[:], ClientOpId: []byte(d.op), NewCode: newCode,
	}
	if change != nil {
		change(req)
	}
	res, err := d.h.VerifyAndEnroll(d.t.Context(), transport.VerifyEnrollInput{StreamID: d.stream, SelectedVersion: ver, Enroll: req}, nil)
	if err == nil && res.Pending != nil {
		if res.Session != nil || res.Self != nil {
			d.t.Fatal("a waiting device got a session")
		}
		if err := controlproto.ValidateEnrollPending(res.Pending); err != nil {
			d.t.Fatalf("the agent would refuse the answer: %v", err)
		}
	}
	return res, err
}

func (d *loginDevice) wantState(want controlv1.EnrollPendingState, newCode bool) *controlv1.EnrollPending {
	d.t.Helper()
	res, err := d.enroll(3, "", newCode, nil)
	if err != nil {
		d.t.Fatal(err)
	}
	if got := res.Pending.GetState(); got != want {
		d.t.Fatalf("state = %v, want %v", got, want)
	}
	return res.Pending
}

func addLoginUser(t *testing.T, s store.Repository, name string, netID store.ID, now int64) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(t.Context(), store.CreateUserParams{
		UserID: id, Username: name, PasswordHash: "synthetic-verifier-one",
		Grants: []store.RoleGrant{{Role: store.RoleMember, NetworkID: &netID}}, NowUnix: now,
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionUserCreate, TargetType: "user", Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func confirmLogin(t *testing.T, s store.Repository, code string, pep [32]byte, machine [32]byte, user store.ID, now int64) *store.JoinRequestResult {
	t.Helper()
	res, err := s.ConfirmJoinRequest(context.Background(), store.ConfirmJoinRequestParams{
		CodeHMAC: joincode.MAC(pep, code), MachinePubKey: machine, UserID: user, AllocateIPs: ipam.AllocateLowestFree, NowUnix: now,
		Audit: store.AuditInput{Actor: "user", Action: store.AuditActionJoinConfirm, TargetType: "join_request", Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func loginFixture(t *testing.T) (store.Repository, store.ID, [32]byte, *fakeMonotonicClock, *Handler) {
	t.Helper()
	s, netID, pep, clk, _ := setupHandlerFixture(t)
	h, err := NewHandler(HandlerConfig{
		ControllerID: "ctrl.test", Repo: s, Pepper: pep, MonoNow: clk.Now, WallNow: clk.Now, LoginOrigin: loginTestOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := pep.Bytes()
	return s, netID, raw, clk, h
}

func TestAB01_LoginNeedsAConfirmedCode(t *testing.T) {
	s, netID, pep, clk, h := loginFixture(t)
	alice := addLoginUser(t, s, "alice", netID, clk.Now().Unix())
	d := newLoginDevice(t, h, netID)

	first := d.wantState(controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN, true)
	if !joincode.IsCanonical(first.UserCode) || first.LoginOrigin != loginTestOrigin || first.ExpiresAtUnixS != clk.Now().Unix()+store.JoinCodeLifetimeSeconds {
		t.Fatal("the first answer has no usable code, origin or expiry")
	}
	if again := d.wantState(controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN, false); again.UserCode != "" {
		t.Fatal("the controller repeated a code")
	}
	if _, err := d.enroll(3, "", true, nil); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("another code at once = %v, want ResourceExhausted", err)
	}
	if _, err := s.GetNodeByMachinePubKey(t.Context(), d.pub); err == nil {
		t.Fatal("a device became a node before the login")
	}

	made := confirmLogin(t, s, first.UserCode, pep, d.pub, alice, clk.Now().Unix())
	res, err := d.enroll(3, "", false, nil)
	if err != nil || res.Pending != nil || res.Session.NodeID != made.Node.Node.NodeID.String() || !bytes.Equal(res.Self.GetNodePublicKey(), d.nodeKey[:]) {
		t.Fatalf("enrollment after the login = %+v, %v", res, err)
	}
	if owner := made.Node.Node.OwnerUserID; owner == nil || *owner != alice {
		t.Fatal("the node does not belong to the account that confirmed it")
	}
	if m := h.Metrics(); m.EnrollPending != 2 {
		t.Fatalf("pending answers = %d, want 2", m.EnrollPending)
	}
}

func TestLogin_ExpiredAndUnknownRequests(t *testing.T) {
	s, netID, _, clk, h := loginFixture(t)
	d := newLoginDevice(t, h, netID)
	d.wantState(controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED, false)
	first := d.wantState(controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN, true)
	clk.Advance(time.Duration(store.JoinCodeLifetimeSeconds) * time.Second)
	// The answer does not wait for the maintenance pass.
	d.wantState(controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED, false)
	if _, err := s.MaintainJoinRequests(t.Context(), clk.Now().Unix(), 10); err != nil {
		t.Fatal(err)
	}
	d.wantState(controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED, false)
	if second := d.wantState(controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN, true); second.UserCode == first.UserCode {
		t.Fatal("the controller used a code twice")
	}
}

func TestAB10_LoginRefusedForOldAgentsAndWithoutAccounts(t *testing.T) {
	s, netID, _, clk, h := loginFixture(t)
	d := newLoginDevice(t, h, netID)
	for minor := range uint32(3) {
		if _, err := d.enroll(minor, "", false, nil); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("login on 1.%d = %v, want InvalidArgument", minor, err)
		}
	}
	plain, err := NewHandler(HandlerConfig{ControllerID: "ctrl.test", Repo: s, Pepper: h.pepper, MonoNow: clk.Now, WallNow: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	d.h = plain
	if _, err := d.enroll(3, "", true, nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("login without accounts = %v, want FailedPrecondition", err)
	}
}

func TestAB02_LoginNeedsTheMachineProof(t *testing.T) {
	s, netID, _, _, h := loginFixture(t)
	d := newLoginDevice(t, h, netID)
	_, err := d.enroll(3, "", true, func(r *controlv1.EnrollRequest) { r.Proof.Signature[0] ^= 1 })
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("login with a bad proof = %v, want Unauthenticated", err)
	}
	if page, err := s.ListAuditEvents(t.Context(), &netID, store.PageRequest{}); err != nil || len(page.Items) != 1 {
		t.Fatalf("a bad proof changed the state: %v", err)
	}
}
