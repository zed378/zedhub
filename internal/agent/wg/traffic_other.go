//go:build !linux && !windows && !darwin

package wg

import "context"

// Traffic returns ErrUnsupportedPlatform outside Linux.
// Callers must accept decreasing counters because a recreated device starts at zero.
func (*Manager) Traffic(context.Context) (map[[KeySize]byte]PeerTraffic, error) {
	return nil, ErrUnsupportedPlatform
}
