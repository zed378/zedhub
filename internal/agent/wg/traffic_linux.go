//go:build linux

package wg

import (
	"context"
	"encoding/binary"
	"math"
	"net"

	"github.com/zed378/zedhub/internal/controlproto"
	"golang.org/x/sys/unix"
)

// Traffic returns the counters of the current device, or an error when there is no device.
// Callers must accept decreasing counters because a recreated device starts at zero.
// Calls serialize with Apply/Teardown and honor cancellation without spawning a worker goroutine (AB-21).
func (m *Manager) Traffic(ctx context.Context) (map[[KeySize]byte]PeerTraffic, error) {
	if m == nil {
		return nil, ErrOwnershipCollision
	}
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
		return kernelTraffic(ctx, m.ifname)
	case BackendUserspace:
		if m.uapiLn == nil {
			return nil, errTrafficRead
		}
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", m.uapiLn.Addr().String())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errTrafficRead
		}
		defer func() { _ = c.Close() }()
		return readTrafficSocket(ctx, c, netlinkIOTimeout)
	default:
		return nil, ErrInvalidConfig
	}
}

func kernelTraffic(ctx context.Context, name string) (map[[KeySize]byte]PeerTraffic, error) {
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
		return nil, errTrafficRead
	}
	id, err := parseHandshakeFamily(family[0].data)
	if err != nil {
		return nil, errTrafficRead
	}
	request = append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendAttr(nil, unix.WGDEVICE_A_IFNAME, append([]byte(name), 0))...)
	messages, err := c.roundTrip(id, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, request)
	// Wipe owned payloads even on parse failure so private/preshared keys are not retained (AB-21).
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
			return nil, errTrafficRead
		}
	}
	return parseTrafficNetlink(messages)
}

type peerTrafficSeen struct {
	traffic PeerTraffic
	haveRx  bool
	haveTx  bool
}

func parseTrafficNetlink(messages []parsedNLMsg) (map[[KeySize]byte]PeerTraffic, error) {
	// ADR-120, PG-35: match the handshake dump budget independently of the
	// userspace UAPI ceiling (AB-05).
	const trafficMaxBytes = netlinkMaxBytes
	total := 0
	out := make(map[[KeySize]byte]PeerTraffic)
	seen := make(map[[KeySize]byte]peerTrafficSeen)
	for _, msg := range messages {
		if len(msg.data) > trafficMaxBytes-total || len(msg.data) < 4 || msg.data[0] != unix.WG_CMD_GET_DEVICE || msg.data[1] != 1 {
			return nil, errTrafficRead
		}
		total += len(msg.data)
		attrs, err := parseAttrs(msg.data[4:])
		if err != nil {
			return nil, errTrafficRead
		}
		for _, a := range attrs {
			if a.typ != unix.WGDEVICE_A_PEERS {
				continue
			}
			peers, err := parseAttrs(a.val)
			if err != nil {
				return nil, errTrafficRead
			}
			for _, peer := range peers {
				if err := projectTrafficPeer(out, seen, peer.val); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func projectTrafficPeer(out map[[KeySize]byte]PeerTraffic, seen map[[KeySize]byte]peerTrafficSeen, raw []byte) error {
	attrs, err := parseAttrs(raw)
	if err != nil {
		return errTrafficRead
	}
	var key [KeySize]byte
	var rx, tx uint64
	haveKey, haveRx, haveTx := false, false, false
	for _, a := range attrs {
		switch a.typ {
		case unix.WGPEER_A_PUBLIC_KEY:
			if haveKey || len(a.val) != KeySize {
				return errTrafficRead
			}
			copy(key[:], a.val)
			haveKey = true
		case unix.WGPEER_A_RX_BYTES:
			if haveRx || len(a.val) != 8 {
				return errTrafficRead
			}
			rx = binary.NativeEndian.Uint64(a.val)
			if rx > math.MaxInt64 {
				return errTrafficRead
			}
			haveRx = true
		case unix.WGPEER_A_TX_BYTES:
			if haveTx || len(a.val) != 8 {
				return errTrafficRead
			}
			tx = binary.NativeEndian.Uint64(a.val)
			if tx > math.MaxInt64 {
				return errTrafficRead
			}
			haveTx = true
		}
	}
	if !haveKey || key == ([KeySize]byte{}) {
		return errTrafficRead
	}
	prev, exists := seen[key]
	if !exists && len(out) >= controlproto.MaxPeersPerView {
		return errTooManyTrafficPeers
	}
	// Kernel multipart dumps may repeat a peer for AllowedIPs continuations.
	if haveRx {
		if prev.haveRx && prev.traffic.Received != rx {
			return errTrafficRead
		}
		prev.traffic.Received = rx
		prev.haveRx = true
	}
	if haveTx {
		if prev.haveTx && prev.traffic.Sent != tx {
			return errTrafficRead
		}
		prev.traffic.Sent = tx
		prev.haveTx = true
	}
	seen[key] = prev
	out[key] = prev.traffic
	return nil
}
