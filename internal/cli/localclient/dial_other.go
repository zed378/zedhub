//go:build !linux && !windows && !darwin

package localclient

import (
	"context"
	"errors"
	"net"
)

// DefaultSocket keeps the Linux name, although nothing answers there.
const DefaultSocket = "/run/zedhub/agent.sock"

var ErrUnsupported = errors.New("local agent transport is not supported on this operating system")

func dialLocal(context.Context, string, string) (net.Conn, error) { return nil, ErrUnsupported }
