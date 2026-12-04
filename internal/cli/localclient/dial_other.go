//go:build !linux

package localclient

import (
	"context"
	"errors"
	"net"
)

var ErrUnsupported = errors.New("local agent transport is supported only on Linux in Phase 1")

func dialLocal(context.Context, string, string) (net.Conn, error) { return nil, ErrUnsupported }
