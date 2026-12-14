package netmap

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB11_AB21_PollFailureClosesAllAndRefusesSubscriptions(t *testing.T) {
	r := &pollRepository{fail: true, readErr: errors.New("synthetic credential marker")}
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	var contexts []context.Context
	for _, id := range []string{"22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"} {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		contexts = append(contexts, ctx)
		nodeID := fixtureID(t, id)
		h.subs[nodeID] = &subscriberState{nodeID: nodeID, cancel: cancel}
	}
	err = h.PollOnce(t.Context())
	if !errors.Is(err, store.ErrStorage) || strings.Contains(err.Error(), "synthetic credential marker") {
		t.Fatalf("unsafe/unclassified poll error: %v", err)
	}
	for _, ctx := range contexts {
		if ctx.Err() == nil {
			t.Fatal("subscriber survived failed poll")
		}
	}
	session := &transport.AuthenticatedSession{
		NetworkID: "11111111-1111-4111-8111-111111111111",
		NodeID:    "22222222-2222-4222-8222-222222222222",
		SelectedVersion: controlproto.ProtocolVersion{
			Major: controlproto.SupportedProtocolMajor,
			Minor: controlproto.SupportedProtocolMinor,
		},
	}
	req := &controlv1.SubscribeNetmapRequest{ProtocolMajor: controlproto.SupportedProtocolMajor, ProtocolMinor: controlproto.SupportedProtocolMinor}
	err = h.StreamNetmap(t.Context(), session, req, &transport.SubscriberSender{})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("subscription during failure: %v", err)
	}
	r.fail = false
	if err := h.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	// An invalid snapshot read is intentional: reaching it proves admission reopened,
	// without constructing a transport-owned outbound queue (ADR-103).
	r.snapshotErr = store.ErrNotFound
	err = h.StreamNetmap(t.Context(), session, req, &transport.SubscriberSender{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("subscription after recovery: %v", err)
	}
}

type failedSnapshotRepo struct {
	pollRepository
	reads int
}

func (r *failedSnapshotRepo) ReadNetworkSnapshotForNode(context.Context, store.ID, store.ID) (*store.NetmapSnapshotInput, error) {
	r.reads++
	return nil, store.ErrStorage
}

func TestAB11_FailedSubscriberSkipsRestOfPollBatch(t *testing.T) {
	r := &failedSnapshotRepo{}
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	sub := &subscriberState{nodeID: node, initialized: true, highWaterCommitPos: 10, seq: 1, cancel: cancel}
	h.subs[node] = sub
	if err := h.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != context.Canceled || sub.highWaterCommitPos != 10 || sub.seq != 1 || h.lastPolledPos != 12 {
		t.Fatal("snapshot failure did not isolate the subscriber from poll progress")
	}
	if r.reads != 1 {
		t.Fatalf("snapshot reads = %d, want 1 before stream cleanup", r.reads)
	}
}

type initializingPollRepo struct {
	pollRepository
	entered chan struct{}
}

type cancelingPollRepo struct {
	pollRepository
	cancel context.CancelFunc
}

func (r *cancelingPollRepo) ListOutboxEventsAfter(context.Context, int64, int) ([]store.OutboxEvent, error) {
	r.cancel()
	return nil, errors.New("synthetic credential marker")
}

func TestAB21_PollFailureConcurrentCancellationRedactsError(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h, err := NewHub(HubConfig{Repo: &cancelingPollRepo{cancel: cancel}, HistoryEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.PollOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled poll error = %v", err)
	}
}

func (r *initializingPollRepo) ReadNetworkSnapshotForNode(ctx context.Context, _, _ store.ID) (*store.NetmapSnapshotInput, error) {
	close(r.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestAB11_PollFailureCancelsInitializingSubscription(t *testing.T) {
	r := &initializingPollRepo{pollRepository: pollRepository{fail: true}, entered: make(chan struct{})}
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	t.Cleanup(func() {
		cancel()
		if err := <-done; status.Code(err) != codes.Canceled {
			t.Errorf("subscription cancellation = %v", err)
		}
	})
	go func() {
		done <- h.StreamNetmap(ctx,
			&transport.AuthenticatedSession{
				NetworkID: "11111111-1111-4111-8111-111111111111",
				NodeID:    "22222222-2222-4222-8222-222222222222",
				SelectedVersion: controlproto.ProtocolVersion{
					Major: controlproto.SupportedProtocolMajor,
					Minor: controlproto.SupportedProtocolMinor,
				},
			},
			&controlv1.SubscribeNetmapRequest{ProtocolMajor: controlproto.SupportedProtocolMajor, ProtocolMinor: controlproto.SupportedProtocolMinor},
			&transport.SubscriberSender{})
	}()
	select {
	case <-r.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("subscription did not begin snapshot read")
	}
	if err := h.PollOnce(t.Context()); err == nil {
		t.Fatal("poll unexpectedly succeeded")
	}
	select {
	case err := <-done:
		done <- err
		if status.Code(err) != codes.Canceled {
			t.Fatalf("initializing subscription = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("initializing subscription was not canceled")
	}
}
