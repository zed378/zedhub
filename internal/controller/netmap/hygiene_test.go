package netmap

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

type hygieneInitialRepository struct {
	store.Repository
	err error
}

func (r hygieneInitialRepository) LatestOutboxCommitPos(context.Context) (int64, error) {
	return 0, r.err
}

// AB-21: initial cursor reads need the same redaction as subsequent outbox polls.
func TestAB21_NewHubRedactsInitialRepositoryFailure(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_repository_input"
	_, err := NewHub(HubConfig{Repo: hygieneInitialRepository{err: errors.New(canary)}, HistoryEpoch: 7})
	if err == nil {
		t.Fatal("failed repository read accepted")
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatal("hub initialization exposed repository diagnostics")
	}
	if !errors.Is(err, store.ErrStorage) {
		t.Fatal("missing storage error category")
	}
}
