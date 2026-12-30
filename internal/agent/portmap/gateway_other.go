//go:build !linux && !windows && !darwin

package portmap

// DefaultGateway finds no router on this platform yet, so no mapping is made
// (P2-08 section 03).
func DefaultGateway(string) (Gateway, bool) { return Gateway{}, false }
