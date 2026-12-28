package transport

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
)

type stubRoutes struct {
	seen chan store.ID
	set  func([]netip.Prefix) (int, error)
	exit func(ipv4, ipv6 bool) error
}

func (r *stubRoutes) SetAdvertisedRoutes(_ context.Context, _, node store.ID, prefixes []netip.Prefix) (int, error) {
	r.seen <- node
	return r.set(prefixes)
}

func (r *stubRoutes) SetExitOffer(_ context.Context, _, node store.ID, ipv4, ipv6 bool) error {
	r.seen <- node
	return r.exit(ipv4, ipv6)
}

func newRoutesHarness(t *testing.T, routes RouteService) *discoHarness {
	t.Helper()
	h := &discoHarness{t: t, ids: make(chan string, 4), clock: newFakeClock()}
	_, h.client, h.logs = startTestServer(t, ServerConfig{
		ChallengeHandler: &nodeHandler{ids: h.ids}, Now: h.clock.Now, Routes: routes, NetmapStreamer: snapshotStreamer(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	h.ctx = ctx
	return h
}

func routesMessage(prefixes ...string) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetAdvertisedRoutes{
		SetAdvertisedRoutes: &controlv1.SetAdvertisedRoutesRequest{Prefixes: prefixes},
	}}
}

// AB-18: the list belongs to the node of the session. A refusal keeps the stream
// open, because the node would otherwise lose its tunnel.
func TestAB18_AdvertisementAnswersKeepStreamOpen(t *testing.T) {
	const canary = "synthetic store failure"
	routes := &stubRoutes{seen: make(chan store.ID, 3), set: func(p []netip.Prefix) (int, error) {
		if len(p) == 1 {
			return 1, errors.New(canary)
		}
		return len(p), nil
	}}
	h := newRoutesHarness(t, routes)
	stream := h.subscribe(p11NodeID, 5)
	for _, tc := range []struct {
		prefixes []string
		want     uint32
	}{{[]string{"192.0.2.0/24", "2001:db8::/64"}, 2}, {[]string{"192.0.2.0/24"}, 0}, {nil, 0}} {
		resp := exchange(t, stream, routesMessage(tc.prefixes...)).GetSetAdvertisedRoutesResponse()
		if resp == nil || resp.GetAcceptedCount() != tc.want {
			t.Fatalf("%v: answer %v, want %d", tc.prefixes, resp, tc.want)
		}
		if node := <-routes.seen; node.String() != p11NodeID {
			t.Fatalf("stored for %s, want the authenticated node", node)
		}
	}
	if bytes.Contains(h.logs.Bytes(), []byte(canary)) || bytes.Contains(h.logs.Bytes(), []byte("192.0.2.0")) {
		t.Fatal("the store error or a prefix reached the log")
	}
}

func TestAB18_AdvertisementWithoutServiceIsRefused(t *testing.T) {
	h := newRoutesHarness(t, nil)
	stream := h.subscribe(p11NodeID, 5)
	if resp := exchange(t, stream, routesMessage("192.0.2.0/24")).GetSetAdvertisedRoutesResponse(); resp == nil || resp.GetAcceptedCount() != 0 {
		t.Fatalf("answer without a service = %v", resp)
	}
}

func TestAB04_AdvertisementLimits(t *testing.T) {
	routes := &stubRoutes{seen: make(chan store.ID, 16), set: func(p []netip.Prefix) (int, error) { return len(p), nil }}
	// The codec refuses a bad list on both sides (controlproto); the version is
	// known only here.
	h := newRoutesHarness(t, routes)
	stream := h.subscribe(p11NodeID, 4)
	if err := stream.Send(routesMessage("192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, stream, codes.InvalidArgument)
	if n := len(routes.seen); n != 0 {
		t.Fatal("a list of an older protocol was stored")
	}

	h = newRoutesHarness(t, routes)
	stream = h.subscribe(p11NodeID, 5)
	for range discoKeysPerWindow {
		exchange(t, stream, routesMessage())
	}
	if err := stream.Send(routesMessage()); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, stream, codes.ResourceExhausted)
}
