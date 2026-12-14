package admin

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

type ulaRepository struct {
	store.Repository
	count int
	fail  bool
}

func TestADR141ULACollectionDiagnostic(t *testing.T) {
	_, err := collectAllULAPrefixes(t.Context(), ulaRepository{count: 4097})
	var stderr bytes.Buffer
	if code := handleExitError(err, &stderr); code != ExitError || stderr.String() != "error: network limit exceeded\n" {
		t.Fatalf("over-limit exit=%d diagnostic=%q", code, stderr.String())
	}
}

func (r ulaRepository) ListNetworks(ctx context.Context, req store.PageRequest) (*store.Page[store.Network], error) {
	if r.fail {
		return nil, errors.New("synthetic failure")
	}
	start, _ := strconv.Atoi(req.Cursor)
	end := min(start+req.Limit, r.count)
	p := &store.Page[store.Network]{Items: make([]store.Network, end-start)}
	if end < r.count {
		p.NextCursor = strconv.Itoa(end)
	}
	return p, nil
}

// ADR-141: collection succeeds at 4096 networks and fails closed at 4097.
func TestADR141ULACollection(t *testing.T) {
	for _, count := range []int{4096, 4097} {
		got, err := collectAllULAPrefixes(t.Context(), ulaRepository{count: count})
		if count == 4096 && (err != nil || len(got) != count) {
			t.Fatalf("boundary: %v", err)
		}
		if count == 4097 && (err == nil || got != nil) {
			t.Fatal("over-limit collection accepted")
		}
	}
	if got, err := collectAllULAPrefixes(t.Context(), ulaRepository{fail: true}); err == nil || got != nil {
		t.Fatal("repository failure accepted")
	}
}
