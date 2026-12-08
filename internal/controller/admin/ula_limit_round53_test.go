package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

type ulaListingRepository struct {
	store.Repository
	list func(context.Context, store.PageRequest) (*store.Page[store.Network], error)
}

func (r ulaListingRepository) ListNetworks(ctx context.Context, req store.PageRequest) (*store.Page[store.Network], error) {
	return r.list(ctx, req)
}

// ADR-141: bound cross-network work while preserving every prefix at the limit.
func TestCollectAllULAPrefixes_NetworkLimit(t *testing.T) {
	for _, total := range []int{0, 4096, 4097, 4400} {
		t.Run(strconv.Itoa(total), func(t *testing.T) {
			calls := 0
			repo := ulaListingRepository{list: func(_ context.Context, req store.PageRequest) (*store.Page[store.Network], error) {
				calls++
				if req.Limit != store.MaxPageLimit {
					t.Fatalf("page limit = %d, want %d", req.Limit, store.MaxPageLimit)
				}
				start := 0
				if req.Cursor != "" {
					var err error
					start, err = strconv.Atoi(req.Cursor)
					if err != nil {
						t.Fatal(err)
					}
				}
				end := min(start+req.Limit, total)
				page := &store.Page[store.Network]{}
				for i := start; i < end; i++ {
					page.Items = append(page.Items, store.Network{IPv6ULAPrefix: fmt.Sprintf("fd00:%04x::/48", i)})
				}
				if end < total {
					page.NextCursor = strconv.Itoa(end)
				}
				return page, nil
			}}
			prefixes, err := collectAllULAPrefixes(t.Context(), repo)
			if total > 4096 {
				if err == nil || err.Error() != "controller network collection exceeds 4096 networks" {
					t.Fatalf("over-limit collection error = %v, want fixed limit error", err)
				}
				if prefixes != nil {
					t.Fatal("over-limit collection returned partial prefixes")
				}
				if calls != 21 {
					t.Fatalf("listing calls = %d, want stop on first over-limit page (21)", calls)
				}
				var diagnostic bytes.Buffer
				if code := handleExitError(err, &diagnostic); code != ExitError {
					t.Fatalf("limit exit = %d, want %d", code, ExitError)
				}
				if diagnostic.String() != "error: controller network collection exceeds 4096 networks\n" {
					t.Fatalf("limit diagnostic = %q", diagnostic.String())
				}
				return
			}
			if err != nil || len(prefixes) != total {
				t.Fatalf("collection length = %d, error = %v; want %d prefixes", len(prefixes), err, total)
			}
			for i, prefix := range prefixes {
				if prefix != fmt.Sprintf("fd00:%04x::/48", i) {
					t.Fatalf("prefix %d lost or reordered", i)
				}
			}
		})
	}
}

// ADR-141: an incomplete collision set must never authorize ULA generation.
func TestCollectAllULAPrefixes_ListingFailure(t *testing.T) {
	for _, failure := range []error{store.ErrStorage, context.Canceled, context.DeadlineExceeded} {
		t.Run(failure.Error(), func(t *testing.T) {
			calls := 0
			repo := ulaListingRepository{list: func(_ context.Context, req store.PageRequest) (*store.Page[store.Network], error) {
				calls++
				if calls == 1 {
					return &store.Page[store.Network]{Items: []store.Network{{IPv6ULAPrefix: "fd00::/48"}}, NextCursor: "next"}, nil
				}
				if req.Cursor != "next" {
					t.Fatalf("cursor = %q, want next", req.Cursor)
				}
				return nil, failure
			}}
			prefixes, err := collectAllULAPrefixes(t.Context(), repo)
			if !errors.Is(err, failure) || prefixes != nil || calls != 2 {
				t.Fatalf("listing failure: error=%v, prefix count=%d, calls=%d", err, len(prefixes), calls)
			}
		})
	}
}
