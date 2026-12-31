//go:build !linux

package install

import "context"

func platformRun(context.Context, Options) error {
	return ErrUnsupported
}
