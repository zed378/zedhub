//go:build !linux && !windows && !darwin

package wg

import "context"

// PeerHandshakes returns ErrUnsupportedPlatform outside Linux in P1.
func (*Manager) PeerHandshakes(context.Context) (Handshakes, error) {
	return nil, ErrUnsupportedPlatform
}
