//go:build !linux && !windows && !darwin

package identity

import "context"

func (*FileStore) AbandonPending(context.Context) error { return ErrUnsupportedPlatform }
