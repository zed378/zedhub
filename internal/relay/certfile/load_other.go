//go:build !linux

package certfile

import "crypto/tls"

func loadFiles(_, _ string, _ Options) (tls.Certificate, error) {
	return tls.Certificate{}, ErrUnsupported
}
