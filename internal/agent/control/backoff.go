package control

import (
	"crypto/rand"
	"math/big"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

// NextBackoff returns a full-jitter reconnect delay in [0, min(60s, 1s*2^attempt)]
// using crypto/rand (ADR-046).
func NextBackoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	maxCap := controlproto.ReconnectBackoffMax
	shift := attempt
	if shift > 6 {
		shift = 6
	}
	capDur := controlproto.ReconnectBackoffInitial << shift
	if capDur > maxCap {
		capDur = maxCap
	}
	if capDur <= 0 {
		return 0
	}

	n, err := rand.Int(rand.Reader, big.NewInt(int64(capDur)+1))
	if err != nil {
		return capDur
	}
	return time.Duration(n.Int64())
}
