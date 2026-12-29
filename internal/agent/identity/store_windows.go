//go:build windows

package identity

import (
	"bytes"
	"context"
	"errors"
	"os"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

const tempPrefix = ".identity-"

// FileStore keeps the enrollment in the protected state folder (ADR-101,
// ADR-105, ADR-218). A write is durable when it returns.
type FileStore struct{ dir string }

// OpenFileStore verifies the state folder.
func OpenFileStore(dir string) (*FileStore, error) {
	d, err := winfile.OpenProtected(dir, true)
	if err != nil {
		return nil, ErrStorage
	}
	if d.Close() != nil {
		return nil, ErrStorage
	}
	return &FileStore{dir: dir}, nil
}

// with runs do under the lock of the folder. It fails at once when another
// process holds the lock, and the caller may retry.
func (s *FileStore) with(ctx context.Context, do func(*winfile.State) error) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	d, err := winfile.OpenState(s.dir, false)
	if err != nil {
		return ErrStorage
	}
	defer func() {
		if d.Close() != nil && result == nil {
			result = ErrStorage
		}
	}()
	return do(d)
}

func read(d *winfile.State, name string) ([]byte, error) {
	data, err := d.Read(name, MaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissing
	}
	if err != nil {
		return nil, ErrStorage
	}
	return data, nil
}

func write(ctx context.Context, d *winfile.State, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.Write(tempPrefix, name, data, false) != nil {
		return ErrStorage
	}
	return nil
}

func readRecord(d *winfile.State) (*Record, error) {
	data, err := read(d, FileName)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func readPending(d *winfile.State) (*Pending, error) {
	data, err := read(d, PendingFileName)
	if err != nil {
		return nil, err
	}
	return ParsePending(data)
}

// Load returns the enrollment with the configured controller.
func (s *FileStore) Load(ctx context.Context, controllerID string) (record *Record, err error) {
	err = s.with(ctx, func(d *winfile.State) error {
		r, err := readRecord(d)
		if err != nil {
			return err
		}
		if r.ControllerID != controllerID {
			return ErrMismatch
		}
		record = r
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return record, nil
}

// Save stores the enrollment once. Repeating it with the same record succeeds; a
// different one is refused.
func (s *FileStore) Save(ctx context.Context, r Record) error {
	data, err := Encode(r)
	if err != nil {
		return err
	}
	return s.with(ctx, func(d *winfile.State) error {
		// ADR-105: another enrollment must not replace the unanswered one.
		pending, err := readPending(d)
		if err != nil && !errors.Is(err, ErrMissing) {
			return err
		}
		if err == nil && !matchesPending(r, *pending) {
			return ErrMismatch
		}
		old, err := readRecord(d)
		if errors.Is(err, ErrMissing) {
			return write(ctx, d, FileName, data)
		}
		if err != nil {
			return err
		}
		if !same(*old, r) {
			return ErrMismatch
		}
		return ctx.Err()
	})
}

// LoadPending returns the unanswered enrollment for this controller and network.
func (s *FileStore) LoadPending(ctx context.Context, controllerID, networkID string) (pending *Pending, err error) {
	err = s.with(ctx, func(d *winfile.State) error {
		p, err := readPending(d)
		if err != nil {
			return err
		}
		if p.ControllerID != controllerID || p.NetworkID != networkID {
			return ErrMismatch
		}
		pending = p
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return pending, nil
}

// completed reports whether the enrollment of p was stored.
func completed(d *winfile.State, p Pending) error {
	r, err := readRecord(d)
	if err != nil {
		return err
	}
	if !matchesPending(*r, p) {
		return ErrMismatch
	}
	return nil
}

// SavePending stores the operation before the agent sends it.
func (s *FileStore) SavePending(ctx context.Context, p Pending) error {
	data, err := EncodePending(p)
	if err != nil {
		return err
	}
	return s.with(ctx, func(d *winfile.State) error {
		if err := completed(d, p); err != nil && !errors.Is(err, ErrMissing) {
			return err
		}
		old, err := readPending(d)
		if errors.Is(err, ErrMissing) {
			return write(ctx, d, PendingFileName, data)
		}
		if err != nil {
			return err
		}
		if !samePending(*old, p) {
			return ErrMismatch
		}
		return ctx.Err()
	})
}

// RemovePending removes the operation after its enrollment was stored.
func (s *FileStore) RemovePending(ctx context.Context, p Pending) error {
	if _, err := EncodePending(p); err != nil {
		return err
	}
	return s.with(ctx, func(d *winfile.State) error {
		old, err := readPending(d)
		if err != nil && !errors.Is(err, ErrMissing) {
			return err
		}
		if err == nil && !samePending(*old, p) {
			return ErrMismatch
		}
		if err := completed(d, p); err != nil {
			return err
		}
		return removePending(ctx, d)
	})
}

// AbandonPending removes an unanswered operation of a node that is not enrolled
// (ADR-117).
func (s *FileStore) AbandonPending(ctx context.Context) error {
	return s.with(ctx, func(d *winfile.State) error {
		if _, err := read(d, FileName); err == nil {
			return ErrEnrolled
		} else if !errors.Is(err, ErrMissing) {
			return err
		}
		if _, err := readPending(d); err != nil && !errors.Is(err, ErrMissing) {
			return err
		}
		return removePending(ctx, d)
	})
}

func removePending(ctx context.Context, d *winfile.State) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.Remove(PendingFileName) != nil {
		return ErrStorage
	}
	return nil
}

func same(a, b Record) bool {
	return a.Version == b.Version && a.ControllerID == b.ControllerID && a.ControllerURL == b.ControllerURL &&
		a.NetworkID == b.NetworkID && a.NodeID == b.NodeID && bytes.Equal(a.ClientOpID, b.ClientOpID)
}

func matchesPending(r Record, p Pending) bool {
	return r.Version == p.Version && r.ControllerID == p.ControllerID && r.ControllerURL == p.ControllerURL &&
		r.NetworkID == p.NetworkID && bytes.Equal(r.ClientOpID, p.ClientOpID)
}

func samePending(a, b Pending) bool {
	return a.Version == b.Version && a.ControllerID == b.ControllerID && a.ControllerURL == b.ControllerURL &&
		a.NetworkID == b.NetworkID && bytes.Equal(a.ClientOpID, b.ClientOpID)
}
