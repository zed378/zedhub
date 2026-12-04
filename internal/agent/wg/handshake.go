package wg

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

// P1-10 reuses the P1-09 readback ceiling; oversized diagnostics fail rather
// than accumulating a device dump containing secret fields (AB-21).
const handshakeMaxBytes = 64 << 10

var errHandshakeRead = errors.New("wg: invalid or oversized handshake response")

// Handshakes contains only public peer identity and handshake metadata (ADR-099,
// AB-21). A zero time means that no handshake has occurred. Every read returns
// a fresh map; it is diagnostic data, never authorization for a peer.
type Handshakes map[[KeySize]byte]time.Time

func handshakeTime(sec, nsec int64) (time.Time, error) {
	if sec < 0 || nsec < 0 || nsec >= int64(time.Second) {
		return time.Time{}, errHandshakeRead
	}
	if sec == 0 && nsec == 0 {
		return time.Time{}, nil
	}
	return time.Unix(sec, nsec).UTC(), nil
}

func parseHandshakeUAPI(raw []byte) (Handshakes, error) {
	if len(raw) > handshakeMaxBytes || !bytes.HasSuffix(raw, []byte("\n\n")) {
		return nil, errHandshakeRead
	}
	out := make(Handshakes)
	var key [KeySize]byte
	var sec, nsec int64
	haveKey, haveSec, haveNsec, ended := false, false, false, false
	finish := func() error {
		if !haveKey {
			return nil
		}
		stamp, err := handshakeTime(sec, nsec)
		if err != nil {
			return err
		}
		out[key] = stamp
		return nil
	}
	for line := range bytes.SplitSeq(raw[:len(raw)-1], []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		if ended {
			return nil, errHandshakeRead
		}
		field, value, ok := bytes.Cut(line, []byte{'='})
		if !ok {
			return nil, errHandshakeRead
		}
		switch string(field) {
		case "public_key":
			if err := finish(); err != nil {
				return nil, err
			}
			if len(value) != hex.EncodedLen(KeySize) {
				return nil, errHandshakeRead
			}
			if _, err := hex.Decode(key[:], value); err != nil || key == ([KeySize]byte{}) {
				return nil, errHandshakeRead
			}
			if _, exists := out[key]; exists || len(out) >= controlproto.MaxPeersPerView {
				return nil, errHandshakeRead
			}
			haveKey, haveSec, haveNsec = true, false, false
			sec, nsec = 0, 0
		case "last_handshake_time_sec", "last_handshake_time_nsec":
			if !haveKey {
				return nil, errHandshakeRead
			}
			v, err := strconv.ParseInt(string(value), 10, 64)
			if err != nil || v < 0 {
				return nil, errHandshakeRead
			}
			if string(field) == "last_handshake_time_sec" {
				if haveSec {
					return nil, errHandshakeRead
				}
				sec, haveSec = v, true
			} else {
				if haveNsec {
					return nil, errHandshakeRead
				}
				nsec, haveNsec = v, true
			}
		case "errno":
			if !bytes.Equal(value, []byte{'0'}) {
				return nil, errHandshakeRead
			}
			if err := finish(); err != nil {
				return nil, err
			}
			ended = true
		}
	}
	if !ended {
		return nil, errHandshakeRead
	}
	return out, nil
}
