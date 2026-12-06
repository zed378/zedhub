package install

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/state"
)

type refusedFilter struct {
	fakeFilter
	closeErr error
}

func (f refusedFilter) EnsureClosedTable(context.Context, bool) error {
	_ = f.event("refuse-version")
	return filter.ErrUnsupportedNFTVersion
}

func (f refusedFilter) CloseGateOnVersionRefusal(context.Context) error {
	_ = f.event("close-only")
	if f.closeErr == nil {
		f.open = false
	}
	return f.closeErr
}

// ADR-106: neither failed startup nor its later cleanup may use ordinary nft writes.
func TestAB10_RefusedVersionOnlyClosesGate(t *testing.T) {
	for _, closeFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "closed", true: "close-failed"}[closeFails], func(t *testing.T) {
			h := &harness{}
			i, _ := setup(t, h)
			h.rec = &state.Record{}
			h.open = true
			closeErr := error(nil)
			if closeFails {
				closeErr = errors.New("close-only failed")
			}
			i.filter = refusedFilter{fakeFilter: fakeFilter{h}, closeErr: closeErr}
			err := i.Start(context.Background(), [32]byte{2})
			if !errors.Is(err, filter.ErrUnsupportedNFTVersion) || !errors.Is(err, ErrFilterUnavailable) {
				t.Fatalf("refusal classification: %v", err)
			}
			if closeFails && !errors.Is(err, closeErr) {
				t.Fatalf("close failure lost: %v", err)
			}
			if h.open != closeFails {
				t.Fatalf("gate open = %v, close failed = %v", h.open, closeFails)
			}
			_ = i.Down(context.Background())
			_ = i.CloseGateOnExpiry(context.Background())
			_ = i.Start(context.Background(), [32]byte{2})
			if want := []string{"refuse-version", "close-only"}; !reflect.DeepEqual(h.events, want) {
				t.Fatalf("refusal mutated other objects: got %v want %v", h.events, want)
			}
			if s := i.Status(); s.Started || s.GateOpen || s.HasActiveSessionSnapshot {
				t.Fatalf("refused version left ready status: %+v", s)
			}
		})
	}
}

// ADR-106/AB-11: a missing protected record cannot authorize a foreign gate flush.
func TestAB11_RefusedVersionWithoutOwnershipDoesNotClose(t *testing.T) {
	h := &harness{}
	i, _ := setup(t, h)
	i.filter = refusedFilter{fakeFilter: fakeFilter{h}}
	if err := i.Start(context.Background(), [32]byte{2}); !errors.Is(err, filter.ErrUnsupportedNFTVersion) {
		t.Fatalf("version refusal: %v", err)
	}
	_ = i.Down(context.Background())
	if want := []string{"refuse-version"}; !reflect.DeepEqual(h.events, want) {
		t.Fatalf("unowned mutation: got %v want %v", h.events, want)
	}
}
