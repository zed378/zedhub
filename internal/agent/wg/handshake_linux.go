//go:build linux

package wg

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"golang.org/x/sys/unix"
)

// PeerHandshakes reads bounded handshake metadata for either owned backend.
// Calls serialize with Apply/Teardown and honor cancellation while queued and
// during I/O. No returned value or diagnostic carries secret keys (AB-21).
func (m *Manager) PeerHandshakes(ctx context.Context) (Handshakes, error) {
	ctx, cancel := context.WithTimeout(ctx, netlinkIOTimeout)
	defer cancel()
	if err := m.mu.lock(ctx); err != nil {
		return nil, err
	}
	defer m.mu.Unlock()
	if err := m.beginLocked(ctx, false); err != nil {
		return nil, err
	}
	if err := m.requireOwnership(); err != nil {
		return nil, err
	}
	switch m.backend {
	case BackendKernel:
		return kernelHandshakes(ctx, m.ifname)
	case BackendUserspace:
		if m.uapiLn == nil {
			return nil, errHandshakeRead
		}
		// Use the actual owned listener, including any backend path override.
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", m.uapiLn.Addr().String())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errHandshakeRead
		}
		defer func() { _ = c.Close() }()
		return readHandshakeSocket(ctx, c)
	default:
		return nil, ErrInvalidConfig
	}
}

func readHandshakeSocket(ctx context.Context, c net.Conn) (Handshakes, error) {
	ctx, cancel := context.WithTimeout(ctx, netlinkIOTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, errHandshakeRead
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = c.Close(); close(done) })
	defer func() {
		if !stop() {
			<-done
		}
	}()
	failed := func() (Handshakes, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return nil, context.DeadlineExceeded
		}
		return nil, errHandshakeRead
	}
	if n, err := io.WriteString(c, "get=1\n\n"); err != nil || n != 7 {
		return failed()
	}
	raw := make([]byte, handshakeMaxBytes+1)
	defer clear(raw)
	used := 0
	for used < len(raw) {
		n, err := c.Read(raw[used:])
		used += n
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if used > handshakeMaxBytes {
			return nil, errHandshakeRead
		}
		if bytes.Contains(raw[:used], []byte("\n\n")) {
			return parseHandshakeUAPI(raw[:used])
		}
		if err != nil || n == 0 {
			return failed()
		}
	}
	return nil, errHandshakeRead
}

func kernelHandshakes(ctx context.Context, name string) (Handshakes, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, safeWGError(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, safeWGError(err)
	}
	c := &netlinkClient{fd: fd, ctx: ctx}
	request := append([]byte{unix.CTRL_CMD_GETFAMILY, 2, 0, 0}, appendAttr(nil, unix.CTRL_ATTR_FAMILY_NAME, []byte("wireguard\x00"))...)
	family, err := c.roundTrip(unix.GENL_ID_CTRL, unix.NLM_F_REQUEST, request)
	if err != nil {
		return nil, err
	}
	if len(family) != 1 || family[0].hdr.Type != unix.GENL_ID_CTRL {
		return nil, errHandshakeRead
	}
	id, err := parseHandshakeFamily(family[0].data)
	if err != nil {
		return nil, err
	}
	request = append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendAttr(nil, unix.WGDEVICE_A_IFNAME, append([]byte(name), 0))...)
	messages, err := c.roundTrip(id, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, request)
	// The kernel includes private/preshared attributes in a device dump. Wipe
	// owned payloads even on a parse failure and expose only the projection (AB-21).
	defer func() {
		for _, msg := range messages {
			clear(msg.data)
		}
	}()
	if err != nil {
		return nil, err
	}
	for _, msg := range messages {
		if msg.hdr.Type != id {
			return nil, errHandshakeRead
		}
	}
	return parseHandshakeNetlink(messages)
}

func parseHandshakeFamily(raw []byte) (uint16, error) {
	if len(raw) < 4 || len(raw) > handshakeMaxBytes || raw[0] != unix.CTRL_CMD_NEWFAMILY {
		return 0, errHandshakeRead
	}
	attrs, err := parseAttrs(raw[4:])
	if err != nil {
		return 0, errHandshakeRead
	}
	var id uint16
	for _, a := range attrs {
		if a.typ == unix.CTRL_ATTR_FAMILY_ID {
			if len(a.val) != 2 || id != 0 {
				return 0, errHandshakeRead
			}
			id = binary.NativeEndian.Uint16(a.val)
		}
	}
	if id < unix.GENL_MIN_ID {
		return 0, errHandshakeRead
	}
	return id, nil
}

func parseHandshakeNetlink(messages []parsedNLMsg) (Handshakes, error) {
	// ADR-120, PG-35: initial dump budget; the userspace handshake response
	// and family/attribute parser limits remain independent (AB-05).
	const handshakeMaxBytes = netlinkMaxBytes
	total := 0
	out := make(Handshakes)
	for _, msg := range messages {
		if len(msg.data) > handshakeMaxBytes-total || len(msg.data) < 4 || msg.data[0] != unix.WG_CMD_GET_DEVICE || msg.data[1] != 1 {
			return nil, errHandshakeRead
		}
		total += len(msg.data)
		attrs, err := parseAttrs(msg.data[4:])
		if err != nil {
			return nil, errHandshakeRead
		}
		for _, a := range attrs {
			if a.typ != unix.WGDEVICE_A_PEERS {
				continue
			}
			peers, err := parseAttrs(a.val)
			if err != nil {
				return nil, errHandshakeRead
			}
			for _, peer := range peers {
				if err := projectHandshakePeer(out, peer.val); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func projectHandshakePeer(out Handshakes, raw []byte) error {
	attrs, err := parseAttrs(raw)
	if err != nil {
		return errHandshakeRead
	}
	var key [KeySize]byte
	var stamp time.Time
	haveKey, haveStamp := false, false
	for _, a := range attrs {
		switch a.typ {
		case unix.WGPEER_A_PUBLIC_KEY:
			if haveKey || len(a.val) != KeySize {
				return errHandshakeRead
			}
			copy(key[:], a.val)
			haveKey = true
		case unix.WGPEER_A_LAST_HANDSHAKE_TIME:
			if haveStamp || len(a.val) != 16 {
				return errHandshakeRead
			}
			sec, ns := binary.NativeEndian.Uint64(a.val), binary.NativeEndian.Uint64(a.val[8:])
			if sec > math.MaxInt64 || ns >= uint64(time.Second) {
				return errHandshakeRead
			}
			stamp, err = handshakeTime(int64(sec), int64(ns)) // #nosec G115 -- both values range checked above
			if err != nil {
				return err
			}
			haveStamp = true
		}
	}
	if !haveKey || key == ([KeySize]byte{}) {
		return errHandshakeRead
	}
	old, exists := out[key]
	if !exists && len(out) >= controlproto.MaxPeersPerView {
		return errHandshakeRead
	}
	// Kernel multipart dumps may repeat the public key for AllowedIPs continuations.
	if exists && haveStamp && !old.IsZero() && !old.Equal(stamp) {
		return errHandshakeRead
	}
	if !exists || haveStamp {
		out[key] = stamp
	}
	return nil
}
