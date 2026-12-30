//go:build linux || windows || darwin

package bootstrap

import (
	"context"
	"sync"

	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

// rekey puts an accepted key pair into use. Installer, receiver, relay and
// disco sessions all hold the old keys, so the process is composed again rather
// than changed in place (ADR-208).
type rekey struct {
	stateDir string
	current  *keys.Identity
	preparer *enrollflow.Preparer
	events   *EventLogger

	mu      sync.Mutex
	stop    context.CancelFunc
	wanted  bool
	workers sync.WaitGroup
}

func (r *rekey) Stage() (*keys.Identity, error) { return r.current.StageNext(r.stateDir) }
func (r *rekey) Staged() (bool, error)          { return keys.NextStaged(r.stateDir) }
func (r *rekey) Discard() error                 { return keys.DiscardNext(r.stateDir) }

// run gives the process a context that adopt can end.
func (r *rekey) run(ctx context.Context, f func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.mu.Lock()
	r.stop = cancel
	wanted := r.wanted
	r.mu.Unlock()
	if wanted {
		cancel()
	}
	err := f(ctx)
	r.workers.Wait()
	return err
}

// adopt commits the staged pair if it holds nodeKey. The disk changes before
// the old tunnel ends, so a crash in between starts with the new keys.
func (r *rekey) adopt(nodeKey [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.wanted {
		return nil
	}
	if err := keys.CommitNext(r.stateDir, nodeKey); err != nil {
		return ErrStartup
	}
	r.wanted = true
	r.events.Startup("rekey", nil)
	if r.stop != nil {
		r.stop()
	}
	return nil
}

// observed handles a netmap that names another key for this node. The usual
// cause is an approval, or an answer that got lost, after this host staged the
// key. A key that is not staged here changes nothing.
func (r *rekey) observed(nodeKey [32]byte) {
	r.workers.Add(1)
	go func() {
		defer r.workers.Done()
		_ = r.adopt(nodeKey)
	}()
}

func (r *rekey) RestartWanted() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.wanted
}

// Reauth serves the local socket. Its answer still reaches the client: the
// supervisor lets admitted requests finish before it stops.
func (r *rekey) Reauth(ctx context.Context, req localapi.ReauthRequest) error {
	nodeKey, err := r.preparer.Reauth(ctx, req)
	// The netmap can bring the accepted key first and end this request.
	if err != nil && r.RestartWanted() {
		return nil
	}
	if err != nil || nodeKey == r.current.PublicKeys().Node {
		return err
	}
	return r.adopt(nodeKey)
}
