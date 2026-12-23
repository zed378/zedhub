package wg

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

// Reuse the handshake UAPI ceiling so oversized device dumps fail closed
// before retaining secret fields (AB-04, AB-21, P2-07 section 22.1).
const trafficMaxBytes = handshakeMaxBytes

var (
	errTrafficRead         = errors.New("wg: invalid or oversized traffic response")
	errTooManyTrafficPeers = errors.New("wg: too many peers in traffic response")
)

// PeerTraffic holds the byte counters of one peer. Received counts only packets
// that WireGuard has authenticated. Callers must accept decreasing counters
// because a recreated device starts at zero.
type PeerTraffic struct {
	Received, Sent uint64
}

func parseTrafficCounter(raw []byte) (uint64, error) {
	if len(raw) == 0 {
		return 0, errTrafficRead
	}
	// Reject signs and whitespace explicitly so "+1" is refused alongside negatives.
	for _, b := range raw {
		if b < '0' || b > '9' {
			return 0, errTrafficRead
		}
	}
	v, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || v < 0 {
		return 0, errTrafficRead
	}
	return uint64(v), nil // #nosec G115 -- v is parsed as non-negative int64
}

func parseTrafficUAPI(raw []byte) (map[[KeySize]byte]PeerTraffic, error) {
	if len(raw) > trafficMaxBytes || !bytes.HasSuffix(raw, []byte("\n\n")) {
		return nil, errTrafficRead
	}
	out := make(map[[KeySize]byte]PeerTraffic)
	var key [KeySize]byte
	var counters PeerTraffic
	haveKey, haveRx, haveTx, ended := false, false, false, false
	finish := func() {
		if haveKey {
			out[key] = counters
		}
	}
	for line := range bytes.SplitSeq(raw[:len(raw)-1], []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		if ended {
			return nil, errTrafficRead
		}
		field, value, ok := bytes.Cut(line, []byte{'='})
		if !ok {
			return nil, errTrafficRead
		}
		switch string(field) {
		case "public_key":
			finish()
			if len(value) != hex.EncodedLen(KeySize) {
				return nil, errTrafficRead
			}
			if _, err := hex.Decode(key[:], value); err != nil || key == ([KeySize]byte{}) {
				return nil, errTrafficRead
			}
			if _, exists := out[key]; exists {
				return nil, errTrafficRead
			}
			if len(out) >= controlproto.MaxPeersPerView {
				return nil, errTooManyTrafficPeers
			}
			haveKey, haveRx, haveTx = true, false, false
			counters = PeerTraffic{}
		case "rx_bytes", "tx_bytes":
			if !haveKey {
				return nil, errTrafficRead
			}
			v, err := parseTrafficCounter(value)
			if err != nil {
				return nil, err
			}
			if string(field) == "rx_bytes" {
				if haveRx {
					return nil, errTrafficRead
				}
				counters.Received, haveRx = v, true
			} else {
				if haveTx {
					return nil, errTrafficRead
				}
				counters.Sent, haveTx = v, true
			}
		case "errno":
			if !bytes.Equal(value, []byte{'0'}) {
				return nil, errTrafficRead
			}
			finish()
			ended = true
		}
	}
	if !ended {
		return nil, errTrafficRead
	}
	return out, nil
}

func readTrafficSocket(ctx context.Context, c net.Conn, timeout time.Duration) (map[[KeySize]byte]PeerTraffic, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, errTrafficRead
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = c.Close(); close(done) })
	defer func() {
		if !stop() {
			<-done
		}
	}()
	failed := func() (map[[KeySize]byte]PeerTraffic, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return nil, context.DeadlineExceeded
		}
		return nil, errTrafficRead
	}
	if n, err := io.WriteString(c, "get=1\n\n"); err != nil || n != 7 {
		return failed()
	}
	raw := make([]byte, trafficMaxBytes+1)
	defer clear(raw)
	used := 0
	for used < len(raw) {
		n, err := c.Read(raw[used:])
		used += n
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if used > trafficMaxBytes {
			return nil, errTrafficRead
		}
		if bytes.Contains(raw[:used], []byte("\n\n")) {
			return parseTrafficUAPI(raw[:used])
		}
		if err != nil || n == 0 {
			return failed()
		}
	}
	return nil, errTrafficRead
}
