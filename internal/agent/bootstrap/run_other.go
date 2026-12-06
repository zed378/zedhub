//go:build !linux

package bootstrap

import "context"

func platformRun(context.Context, Options) error { return ErrUnsupported }
