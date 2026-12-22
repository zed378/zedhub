package admin

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// TestAB04_LimitNetworkNameByteBoundary verifies validateNetworkName accepts
// maxNetworkNameLen and rejects maxNetworkNameLen+1 (AB-04).
func TestAB04_LimitNetworkNameByteBoundary(t *testing.T) {
	if err := validateNetworkName(strings.Repeat("n", maxNetworkNameLen)); err != nil {
		t.Fatalf("validateNetworkName rejected maxNetworkNameLen: %v", err)
	}
	if err := validateNetworkName(strings.Repeat("n", maxNetworkNameLen+1)); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("validateNetworkName accepted maxNetworkNameLen+1: %v", err)
	}
}

type fakeNetworkLister struct {
	store.Repository
	remaining int
}

func (f *fakeNetworkLister) ListNetworks(_ context.Context, req store.PageRequest) (*store.Page[store.Network], error) {
	n := min(f.remaining, req.NormalizeLimit())
	items := make([]store.Network, n)
	for i := range items {
		items[i] = store.Network{IPv6ULAPrefix: "fd00::/48"}
	}
	f.remaining -= n
	next := ""
	if f.remaining > 0 {
		next = "more"
	}
	return &store.Page[store.Network]{Items: items, NextCursor: next}, nil
}

// TestAB04_LimitCollectAllULAPrefixesCountBoundary verifies collectAllULAPrefixes
// accepts maxULACollectionNetworks and refuses one more (ADR-141, AB-04).
func TestAB04_LimitCollectAllULAPrefixesCountBoundary(t *testing.T) {
	got, err := collectAllULAPrefixes(context.Background(), &fakeNetworkLister{remaining: maxULACollectionNetworks})
	if err != nil || len(got) != maxULACollectionNetworks {
		t.Fatalf("collectAllULAPrefixes(maxULACollectionNetworks) = (len=%d err=%v)", len(got), err)
	}
	if _, err := collectAllULAPrefixes(context.Background(), &fakeNetworkLister{remaining: maxULACollectionNetworks + 1}); !errors.Is(err, errULACollectionLimit) {
		t.Fatalf("collectAllULAPrefixes(maxULACollectionNetworks+1) err = %v, want errULACollectionLimit", err)
	}
}
