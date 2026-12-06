package serve

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestAB10_StartupReservesOneDurableEpoch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.db")
	for _, want := range []uint64{2, 4} {
		s, err := sqlite.Open(t.Context(), sqlite.Config{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewNetmapHub(t.Context(), netmap.HubConfig{Repo: s}); err != nil {
			_ = s.Close()
			t.Fatal(err)
		}
		got, err := s.NextHistoryEpoch(t.Context())
		closeErr := s.Close()
		if err != nil || closeErr != nil || got != want {
			t.Fatalf("counter after startup = %d, want %d; err=%v close=%v", got, want, err, closeErr)
		}
	}
}

type failingEpochRepository struct{ store.Repository }

func (*failingEpochRepository) NextHistoryEpoch(context.Context) (uint64, error) {
	return 0, errors.New("untrusted storage diagnostic")
}

func TestAB10_AB21_StartupEpochFailureCreatesNoHub(t *testing.T) {
	hub, err := NewNetmapHub(t.Context(), netmap.HubConfig{Repo: &failingEpochRepository{}})
	if hub != nil || !errors.Is(err, store.ErrStorage) {
		t.Fatalf("startup = %v, %v; want no hub and storage error", hub, err)
	}
	if err.Error() != "reserve controller history epoch: storage failure" {
		t.Fatalf("unexpected diagnostic: %v", err)
	}
}
