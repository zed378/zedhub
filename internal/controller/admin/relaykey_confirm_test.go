package admin

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/store"
)

type listOnlyRepo struct {
	store.Repository
	keys []store.RelaySigningKey
	err  error
}

func (r listOnlyRepo) ListRelaySigningKeys(ctx context.Context, _ store.PageRequest) (*store.Page[store.RelaySigningKey], error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if r.err != nil {
		return nil, r.err
	}
	return &store.Page[store.RelaySigningKey]{Items: r.keys}, nil
}

type removeRecorder struct {
	RelayKeyDir
	removed int
}

func (d *removeRecorder) Remove([relaykey.KeyIDSize]byte) error {
	d.removed++
	return nil
}

func TestRemoveUncommittedKey_KeepsFileUnlessRowIsConfirmedAbsent(t *testing.T) {
	id := [relaykey.KeyIDSize]byte{1, 2, 3}
	for _, tc := range []struct {
		name    string
		repo    listOnlyRepo
		removed int
	}{
		{"row absent", listOnlyRepo{keys: []store.RelaySigningKey{{KeyID: [relaykey.KeyIDSize]byte{9}}}}, 1},
		{"row committed", listOnlyRepo{keys: []store.RelaySigningKey{{KeyID: id}}}, 0},
		{"state unreadable", listOnlyRepo{err: errors.New("canary-raw-error")}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // a canceled command must still be able to confirm
			var stderr bytes.Buffer
			dir := &removeRecorder{}
			removeUncommittedKeyOrWarn(ctx, tc.repo, dir, id, &stderr)
			if dir.removed != tc.removed {
				t.Fatalf("removed = %d, want %d", dir.removed, tc.removed)
			}
			if kept := strings.Contains(stderr.String(), errRelayKeyFileKept.Error()); kept != (tc.removed == 0) {
				t.Fatalf("stderr = %q", stderr.String())
			}
			if strings.Contains(stderr.String(), "canary") {
				t.Fatal("raw error reached stderr")
			}
		})
	}
}
