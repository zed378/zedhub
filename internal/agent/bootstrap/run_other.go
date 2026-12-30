//go:build !linux && !windows && !darwin

package bootstrap

import "context"

func platformRun(context.Context, Options) error { return ErrUnsupported }

func platformReset(context.Context, string) error { return ErrUnsupported }

func platformClearExit(context.Context, string) error { return ErrUnsupported }
