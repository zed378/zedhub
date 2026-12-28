package netmap

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const testRelayID1 = "55555555-5555-4555-8555-555555555555"

func makeTestRelayMap(rev uint64, host string) *controlv1.RelayMap {
	return &controlv1.RelayMap{
		Revision: rev,
		Relays: []*controlv1.RelayEntry{{
			RelayId:       testRelayID1,
			Hostname:      host,
			TlsServerName: host,
			TcpPort:       443,
			UdpStunPort:   3478,
			Addresses:     []string{"192.0.2.10"},
		}},
	}
}

type captureCandidateApplier struct {
	candidates []CandidateView
	integrity  []error
}

func (a *captureCandidateApplier) ApplyView(_ context.Context, c CandidateView) error {
	a.candidates = append(a.candidates, c)
	return nil
}

func (a *captureCandidateApplier) OnIntegrityError(_ context.Context, err error) {
	a.integrity = append(a.integrity, err)
}

func newCaptureReceiver(t *testing.T) (*Receiver, *captureCandidateApplier, *atomic.Int64) {
	t.Helper()
	clock := &atomic.Int64{}
	clock.Store(1500)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	env := peerViewSnapshot()
	var key [32]byte
	copy(key[:], env.GetSnapshot().GetSelf().GetNodePublicKey())
	a := &captureCandidateApplier{}
	r, err := NewReceiver(ReceiverConfig{
		NetworkID:      env.NetworkId,
		NodeID:         env.RecipientNodeId,
		SelfNodePubKey: key,
		Applier:        a,
		MonoNow:        now,
		WallNow:        now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, a, clock
}

func TestReceiver_BuildSubscribeRequestSupportedVersions(t *testing.T) {
	r, _, _ := newCaptureReceiver(t)
	for _, minor := range []uint32{0, 1, 2, 3} {
		req, err := r.BuildSubscribeRequest(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: minor})
		if err != nil {
			t.Fatalf("minor %d rejected: %v", minor, err)
		}
		if req.GetProtocolMajor() != 1 || req.GetProtocolMinor() != minor {
			t.Fatalf("got version %d.%d, want 1.%d", req.GetProtocolMajor(), req.GetProtocolMinor(), minor)
		}
	}
	for _, bad := range []controlproto.ProtocolVersion{{Major: 1, Minor: 7}, {Major: 2, Minor: 0}} {
		if _, err := r.BuildSubscribeRequest(context.Background(), bad); !errors.Is(err, controlproto.ErrUnsupportedVersion) {
			t.Fatalf("version %+v = %v, want ErrUnsupportedVersion", bad, err)
		}
	}
}

func TestReceiver_RejectsVersionMismatchAnd11FieldsOn10Stream(t *testing.T) {
	r, _, _ := newCaptureReceiver(t)
	ctx := context.Background()

	if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0}); err != nil {
		t.Fatal(err)
	}
	// 1.1 envelope on 1.0 stream refused.
	env11 := peerViewSnapshot()
	env11.ProtocolMinor = 1
	if err := r.HandleNetmap(ctx, env11); !errors.Is(err, controlproto.ErrUnsupportedVersion) {
		t.Fatalf("1.1 env on 1.0 stream = %v, want ErrUnsupportedVersion", err)
	}
	// 1.0 envelope with RelayMap refused.
	envRM := peerViewSnapshot()
	envRM.GetSnapshot().RelayMap = makeTestRelayMap(1, "relay-1.zhlab.test")
	if err := r.HandleNetmap(ctx, envRM); err == nil {
		t.Fatal("1.0 env with RelayMap accepted")
	}

	// Reconnect on 1.1: 1.0 envelope refused.
	if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1}); err != nil {
		t.Fatal(err)
	}
	env10 := peerViewSnapshot()
	if err := r.HandleNetmap(ctx, env10); !errors.Is(err, controlproto.ErrUnsupportedVersion) {
		t.Fatalf("1.0 env on 1.1 stream = %v, want ErrUnsupportedVersion", err)
	}
}

func TestReceiver_RelayMapSnapshotDeltaAndDefensiveCopy(t *testing.T) {
	r, a, clock := newCaptureReceiver(t)
	ctx := context.Background()
	if r.RelayMap() != nil {
		t.Fatal("expected nil relay map before install")
	}
	if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1}); err != nil {
		t.Fatal(err)
	}

	// Snapshot with RelayMap installs it.
	env := peerViewSnapshot()
	env.ProtocolMinor = 1
	env.GetSnapshot().RelayMap = makeTestRelayMap(2, "relay-1.zhlab.test")
	if err := r.HandleNetmap(ctx, env); err != nil {
		t.Fatalf("handle 1.1 snapshot: %v", err)
	}
	wantAuth, err := netmapdigest.AuthorizationDigestForVersion(env.GetSnapshot(), 1)
	if err != nil {
		t.Fatal(err)
	}
	wantEnv, err := netmapdigest.EnvelopeDigestForVersion(env, 1)
	if err != nil {
		t.Fatal(err)
	}
	gotCand := a.candidates[len(a.candidates)-1]
	if gotCand.ProtocolMinor != 1 || gotCand.AuthDigest != wantAuth || gotCand.EnvelopeDigest != wantEnv {
		t.Fatalf("candidate minor/digests mismatch: minor=%d", gotCand.ProtocolMinor)
	}

	rm := r.RelayMap()
	if rm == nil || rm.GetRevision() != 2 || rm.GetRelays()[0].GetHostname() != "relay-1.zhlab.test" {
		t.Fatalf("unexpected relay map: %+v", rm)
	}
	// Defensive copy check.
	rm.Revision = 999
	rm.Relays[0].Hostname = "mutated.test"
	rm.Relays[0].Addresses[0] = "198.51.100.1"
	fresh := r.RelayMap()
	if fresh.GetRevision() != 2 || fresh.GetRelays()[0].GetHostname() != "relay-1.zhlab.test" || fresh.GetRelays()[0].GetAddresses()[0] != "192.0.2.10" {
		t.Fatal("caller mutated installed relay map")
	}

	// Delta without relay_map_update leaves relay map unchanged.
	delta1 := peerViewSnapshot()
	delta1.ProtocolMinor = 1
	delta1.Seq, delta1.BaseSeq, delta1.PolicyRevision = 2, 1, 2
	delta1.LeaseIssuedUnixS, delta1.LeaseExpiresUnixS = 0, 0
	delta1.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}
	if err := r.HandleNetmap(ctx, delta1); err != nil {
		t.Fatalf("delta without relay_map_update: %v", err)
	}
	if r.RelayMap().GetRevision() != 2 {
		t.Fatal("delta without relay_map_update altered relay map")
	}

	// Delta with relay_map_update replaces relay map.
	delta2 := peerViewSnapshot()
	delta2.ProtocolMinor = 1
	delta2.Seq, delta2.BaseSeq, delta2.PolicyRevision = 3, 2, 3
	delta2.LeaseIssuedUnixS, delta2.LeaseExpiresUnixS = 0, 0
	delta2.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{
		RelayMapUpdate: makeTestRelayMap(3, "relay-2.zhlab.test"),
	}}
	if err := r.HandleNetmap(ctx, delta2); err != nil {
		t.Fatalf("delta with relay_map_update: %v", err)
	}
	if r.RelayMap().GetRevision() != 3 || r.RelayMap().GetRelays()[0].GetHostname() != "relay-2.zhlab.test" {
		t.Fatalf("delta did not replace relay map: %+v", r.RelayMap())
	}

	// Snapshot without relay_map clears it.
	snap2 := peerViewSnapshot()
	snap2.ProtocolMinor = 1
	snap2.Seq, snap2.PolicyRevision = 4, 4
	if err := r.HandleNetmap(ctx, snap2); err != nil {
		t.Fatalf("snapshot without relay_map: %v", err)
	}
	if r.RelayMap() != nil {
		t.Fatal("snapshot without relay_map did not clear relay map")
	}

	// Install again, then check expiry and detach clear RelayMap().
	snap3 := peerViewSnapshot()
	snap3.ProtocolMinor = 1
	snap3.Seq, snap3.PolicyRevision = 5, 5
	snap3.GetSnapshot().RelayMap = makeTestRelayMap(4, "relay-3.zhlab.test")
	if err := r.HandleNetmap(ctx, snap3); err != nil {
		t.Fatal(err)
	}
	clock.Store(2000)
	if r.RelayMap() != nil {
		t.Fatal("expired lease still returned relay map")
	}
	clock.Store(1500)
	snap4 := peerViewSnapshot()
	snap4.ProtocolMinor = 1
	snap4.Seq, snap4.PolicyRevision = 6, 6
	snap4.GetSnapshot().RelayMap = makeTestRelayMap(5, "relay-4.zhlab.test")
	if err := r.HandleNetmap(ctx, snap4); err != nil {
		t.Fatal(err)
	}
	r.Detach()
	if r.RelayMap() != nil {
		t.Fatal("detached receiver still returned relay map")
	}
}

func TestReceiver_RelayMapRevisionRegressionConflict(t *testing.T) {
	t.Run("snapshot_lower_revision_same_epoch", func(t *testing.T) {
		r, a, _ := newCaptureReceiver(t)
		ctx := context.Background()
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
		s1 := peerViewSnapshot()
		s1.ProtocolMinor = 1
		s1.GetSnapshot().RelayMap = makeTestRelayMap(5, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s1); err != nil {
			t.Fatal(err)
		}
		s2 := peerViewSnapshot()
		s2.ProtocolMinor = 1
		s2.Seq, s2.PolicyRevision = 2, 2
		s2.GetSnapshot().RelayMap = makeTestRelayMap(4, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s2); !errors.Is(err, ErrPolicyRevisionConflict) {
			t.Fatalf("snapshot lower relay_map revision = %v, want ErrPolicyRevisionConflict", err)
		}
		if len(a.integrity) != 1 || !errors.Is(a.integrity[0], ErrPolicyRevisionConflict) {
			t.Fatalf("expected OnIntegrityError(ErrPolicyRevisionConflict), got %v", a.integrity)
		}
	})

	t.Run("delta_lower_revision_same_epoch", func(t *testing.T) {
		r, a, _ := newCaptureReceiver(t)
		ctx := context.Background()
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
		s1 := peerViewSnapshot()
		s1.ProtocolMinor = 1
		s1.GetSnapshot().RelayMap = makeTestRelayMap(5, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s1); err != nil {
			t.Fatal(err)
		}
		d := peerViewSnapshot()
		d.ProtocolMinor = 1
		d.Seq, d.BaseSeq, d.PolicyRevision = 2, 1, 2
		d.LeaseIssuedUnixS, d.LeaseExpiresUnixS = 0, 0
		d.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{
			RelayMapUpdate: makeTestRelayMap(4, "relay-1.zhlab.test"),
		}}
		if err := r.HandleNetmap(ctx, d); !errors.Is(err, ErrPolicyRevisionConflict) {
			t.Fatalf("delta lower relay_map revision = %v, want ErrPolicyRevisionConflict", err)
		}
		if len(a.integrity) != 1 || !errors.Is(a.integrity[0], ErrPolicyRevisionConflict) {
			t.Fatalf("expected OnIntegrityError(ErrPolicyRevisionConflict), got %v", a.integrity)
		}
	})

	t.Run("new_epoch_allows_lower_relay_map_revision", func(t *testing.T) {
		r, _, _ := newCaptureReceiver(t)
		ctx := context.Background()
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
		s1 := peerViewSnapshot()
		s1.ProtocolMinor = 1
		s1.GetSnapshot().RelayMap = makeTestRelayMap(5, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s1); err != nil {
			t.Fatal(err)
		}
		s2 := peerViewSnapshot()
		s2.ProtocolMinor = 1
		s2.HistoryEpoch, s2.Seq, s2.PolicyRevision = 2, 1, 2
		s2.GetSnapshot().RelayMap = makeTestRelayMap(1, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s2); err != nil {
			t.Fatalf("new epoch lower relay_map revision failed: %v", err)
		}
	})

	t.Run("expired_fence_keeps_relay_map_revision_check", func(t *testing.T) {
		r, a, clock := newCaptureReceiver(t)
		ctx := context.Background()
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
		s1 := peerViewSnapshot()
		s1.ProtocolMinor = 1
		s1.GetSnapshot().RelayMap = makeTestRelayMap(5, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s1); err != nil {
			t.Fatal(err)
		}
		clock.Store(2000)
		if r.CheckLease(ctx) {
			t.Fatal("expected lease expiry")
		}
		clock.Store(1500)
		s2 := peerViewSnapshot()
		s2.ProtocolMinor = 1
		s2.Seq, s2.PolicyRevision = 2, 2
		s2.GetSnapshot().RelayMap = makeTestRelayMap(4, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s2); !errors.Is(err, ErrPolicyRevisionConflict) {
			t.Fatalf("expired fence lower relay_map revision = %v, want ErrPolicyRevisionConflict", err)
		}
		if len(a.integrity) < 2 || !errors.Is(a.integrity[len(a.integrity)-1], ErrPolicyRevisionConflict) {
			t.Fatalf("expected OnIntegrityError(ErrPolicyRevisionConflict), got %v", a.integrity)
		}
	})
}

func TestReceiver_ReconnectMinorChangeSamePolicyRevision(t *testing.T) {
	t.Run("no_relay_map_both_directions_succeed", func(t *testing.T) {
		r, _, _ := newCaptureReceiver(t)
		ctx := context.Background()
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0})
		s1 := peerViewSnapshot()
		if err := r.HandleNetmap(ctx, s1); err != nil {
			t.Fatal(err)
		}
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
		s2 := peerViewSnapshot()
		s2.ProtocolMinor = 1
		s2.Seq = 2
		if err := r.HandleNetmap(ctx, s2); err != nil {
			t.Fatalf("1.0->1.1 without relay map failed: %v", err)
		}
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0})
		s3 := peerViewSnapshot()
		s3.Seq = 3
		if err := r.HandleNetmap(ctx, s3); err != nil {
			t.Fatalf("1.1->1.0 without relay map failed: %v", err)
		}
	})

	// PG-51 / ADR-171: a version change under one policy revision keeps the view.
	t.Run("with_relay_map_10_to_11_to_10_same_revision_succeeds", func(t *testing.T) {
		r, a, _ := newCaptureReceiver(t)
		ctx := context.Background()
		for i, minor := range []uint32{0, 1, 0, 1} {
			if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: minor}); err != nil {
				t.Fatal(err)
			}
			s := peerViewSnapshot()
			s.ProtocolMinor, s.Seq = minor, uint64(i+1)
			if minor == 1 {
				s.GetSnapshot().RelayMap = makeTestRelayMap(3, "relay-1.zhlab.test")
			}
			if err := r.HandleNetmap(ctx, s); err != nil {
				t.Fatalf("snapshot %d on 1.%d: %v", i+1, minor, err)
			}
			if (r.RelayMap() != nil) != (minor == 1) {
				t.Fatalf("relay map after 1.%d snapshot: %v", minor, r.RelayMap())
			}
		}
		if len(a.integrity) != 0 {
			t.Fatalf("integrity errors: %v", a.integrity)
		}
	})

	t.Run("a_10_stream_does_not_reset_the_relay_map_check", func(t *testing.T) {
		r, _, _ := newCaptureReceiver(t)
		ctx := context.Background()
		send := func(seq uint64, minor uint32, rm *controlv1.RelayMap) error {
			_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: minor})
			s := peerViewSnapshot()
			s.ProtocolMinor, s.Seq = minor, seq
			s.GetSnapshot().RelayMap = rm
			return r.HandleNetmap(ctx, s)
		}
		if err := send(1, 1, makeTestRelayMap(5, "relay-1.zhlab.test")); err != nil {
			t.Fatal(err)
		}
		if err := send(2, 0, nil); err != nil {
			t.Fatal(err)
		}
		if err := send(3, 1, makeTestRelayMap(4, "relay-1.zhlab.test")); !errors.Is(err, ErrPolicyRevisionConflict) {
			t.Fatalf("older relay map after a 1.0 stream = %v, want ErrPolicyRevisionConflict", err)
		}
	})

	t.Run("with_relay_map_higher_revision_succeeds", func(t *testing.T) {
		r, _, _ := newCaptureReceiver(t)
		ctx := context.Background()
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
		s1 := peerViewSnapshot()
		s1.ProtocolMinor = 1
		s1.GetSnapshot().RelayMap = makeTestRelayMap(1, "relay-1.zhlab.test")
		if err := r.HandleNetmap(ctx, s1); err != nil {
			t.Fatal(err)
		}
		_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0})
		s2 := peerViewSnapshot()
		s2.Seq, s2.PolicyRevision = 2, 2
		if err := r.HandleNetmap(ctx, s2); err != nil {
			t.Fatalf("1.1->1.0 higher revision failed: %v", err)
		}
		if r.RelayMap() != nil {
			t.Fatal("1.0 snapshot left stale relay map")
		}
	})
}

func TestReceiver_RelayMapSameRevisionOtherContentConflict(t *testing.T) {
	ctx := context.Background()
	for _, delta := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			next *controlv1.RelayMap
			want error
		}{
			{"same", relayMapWithAddresses(5, "2001:db8::9", "192.0.2.10"), nil},
			{"address_order", relayMapWithAddresses(5, "192.0.2.10", "2001:db8::9"), nil},
			{"other_content", relayMapWithAddresses(5, "192.0.2.10", "2001:db8::8"), ErrPolicyRevisionConflict},
			{"higher_revision", relayMapWithAddresses(6, "2001:db8::8"), nil},
		} {
			t.Run(fmt.Sprintf("%s/delta=%t", tc.name, delta), func(t *testing.T) {
				r, a, _ := newCaptureReceiver(t)
				_, _ = r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
				s1 := peerViewSnapshot()
				s1.ProtocolMinor = 1
				s1.GetSnapshot().RelayMap = relayMapWithAddresses(5, "2001:db8::9", "192.0.2.10")
				if err := r.HandleNetmap(ctx, s1); err != nil {
					t.Fatal(err)
				}
				s2 := peerViewSnapshot()
				s2.ProtocolMinor, s2.Seq = 1, 2
				if delta {
					s2.BaseSeq, s2.LeaseIssuedUnixS, s2.LeaseExpiresUnixS = 1, 0, 0
					s2.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{RelayMapUpdate: tc.next}}
				} else {
					s2.GetSnapshot().RelayMap = tc.next
				}
				if err := r.HandleNetmap(ctx, s2); !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
				if wantReports := tc.want != nil; (len(a.integrity) == 1) != wantReports {
					t.Fatalf("integrity errors: %v", a.integrity)
				}
			})
		}
	}
}

func relayMapWithAddresses(rev uint64, addrs ...string) *controlv1.RelayMap {
	m := makeTestRelayMap(rev, "relay-1.zhlab.test")
	m.Relays[0].Addresses = addrs
	return m
}
