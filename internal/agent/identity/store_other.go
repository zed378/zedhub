//go:build !linux && !windows && !darwin

package identity

import "context"

// FileStore is unavailable outside Linux in P1 (ADR-101).
type FileStore struct{}

func OpenFileStore(string) (*FileStore, error)                   { return nil, ErrUnsupportedPlatform }
func (*FileStore) Load(context.Context, string) (*Record, error) { return nil, ErrUnsupportedPlatform }
func (*FileStore) Save(context.Context, Record) error            { return ErrUnsupportedPlatform }

func (*FileStore) LoadPending(context.Context, string, string) (*Pending, error) {
	return nil, ErrUnsupportedPlatform
}
func (*FileStore) SavePending(context.Context, Pending) error   { return ErrUnsupportedPlatform }
func (*FileStore) RemovePending(context.Context, Pending) error { return ErrUnsupportedPlatform }
