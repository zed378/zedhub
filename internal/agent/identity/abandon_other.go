//go:build !linux && !windows

package identity

import "context"

func (*FileStore) AbandonPending(context.Context) error { return ErrUnsupportedPlatform }
