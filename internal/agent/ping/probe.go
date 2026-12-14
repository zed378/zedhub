// Package ping implements bounded ICMP echo diagnostics for authorized peers.
package ping

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	MinCount            = 1
	MaxCount            = 20
	DefaultCount        = 4
	MinTimeout          = 100 * time.Millisecond
	MaxTimeout          = 10 * time.Second
	DefaultTimeout      = 2 * time.Second
	MaxRunDuration      = 60 * time.Second
	maxReplyPacketBytes = 1280 // ADR-092 tunnel MTU bounds one unfragmented overlay packet.
	echoPayloadBytes    = 16
	ipv4HeaderBytes     = 20
	icmpHeaderBytes     = 8
	ipv6HeaderBytes     = 40
	ipv4ProtocolICMP    = 1
	ipv6ProtocolICMP    = 58
	ipv4EchoRequest     = 8
	ipv4EchoReply       = 0
	ipv6EchoRequest     = 128
	ipv6EchoReply       = 129
)

var (
	ErrInvalidTarget     = errors.New("invalid echo target")
	ErrInvalidOptions    = errors.New("invalid echo probe options")
	ErrProbeFailed       = errors.New("echo probe failed")
	ErrUnsupported       = errors.New("echo probe is unsupported on this platform")
	ErrInterfaceRequired = errors.New("echo probe requires a managed interface")
)

type Family uint8

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

type Status string

const (
	StatusOK      Status = "ok"
	StatusTimeout Status = "timeout"
)

// Result contains no packet data beyond timing and sequence metadata.
type Result struct {
	Sequence uint16
	PeerIP   netip.Addr
	RTT      time.Duration
	Status   Status
}

// Reply is a parsed echo reply. Payload is copied and bounded by ParseReply.
type Reply struct {
	Source   netip.Addr
	Family   Family
	ID       uint16
	Sequence uint16
	Payload  []byte
}

type packetConn interface {
	SetDeadline(time.Time) error
	WriteTo([]byte, net.Addr) (int, error)
	ReadFrom([]byte) (int, net.Addr, error)
	Close() error
}

// ValidateOptions enforces the local socket contract bounds.
func ValidateOptions(count uint32, timeout time.Duration) error {
	if count < MinCount || count > MaxCount || timeout < MinTimeout || timeout > MaxTimeout {
		return ErrInvalidOptions
	}
	return nil
}

// Probe retains the legacy signature but refuses unbound host routing (P1-10).
// Use ProbeOnInterface with the verified owned overlay interface instead.
func Probe(ctx context.Context, target netip.Addr, count uint32, timeout time.Duration) ([]Result, error) {
	return nil, ErrInterfaceRequired
}

// ProbeOnInterface sends only through the verified owned overlay interface.
// The caller must resolve target from its current authenticated peer view,
// check its outbound grant and lease, and cancel on down/revocation (ADR-055).
func ProbeOnInterface(ctx context.Context, ifname string, target netip.Addr, count uint32, timeout time.Duration) ([]Result, error) {
	if err := ValidateOptions(count, timeout); err != nil {
		return nil, err
	}
	if !validTarget(target) {
		return nil, ErrInvalidTarget
	}
	if !validInterface(ifname) {
		return nil, ErrInterfaceRequired
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, MaxRunDuration)
	defer cancel()

	conn, err := openPacketConn(ctx, ifname, target)
	if err != nil {
		if errors.Is(err, ErrUnsupported) {
			return nil, ErrUnsupported
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrProbeFailed
	}
	defer func() { _ = conn.Close() }()
	return probeWithConn(ctx, target, count, timeout, conn)
}

func validInterface(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func validTarget(target netip.Addr) bool {
	return target.IsValid() && !target.Is4In6() && target.Zone() == "" && target.IsGlobalUnicast()
}

func probeWithConn(ctx context.Context, target netip.Addr, count uint32, timeout time.Duration, conn packetConn) ([]Result, error) {
	if err := ValidateOptions(count, timeout); err != nil {
		return nil, err
	}
	if !validTarget(target) {
		return nil, ErrInvalidTarget
	}
	// Serialize cancellation with deadline installation so it cannot move a
	// canceled socket's deadline back into the future (AB-05).
	var deadlineMu sync.Mutex
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		deadlineMu.Lock()
		defer deadlineMu.Unlock()
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone
		}
	}()

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, ErrProbeFailed
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	results := make([]Result, 0, count)
	addr := &net.IPAddr{IP: net.IP(target.AsSlice())}
	for seq := uint32(1); seq <= count; seq++ {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		var payload [echoPayloadBytes]byte
		if _, err := rand.Read(payload[:]); err != nil {
			return results, ErrProbeFailed
		}
		request := buildRequest(target, id, uint16(seq), payload[:])
		deadline := time.Now().Add(timeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		deadlineMu.Lock()
		err := ctx.Err()
		if err == nil {
			err = conn.SetDeadline(deadline)
		}
		deadlineMu.Unlock()
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		if err != nil {
			return results, ErrProbeFailed
		}
		start := time.Now()
		if n, err := conn.WriteTo(request, addr); err != nil || n != len(request) {
			if ctx.Err() != nil {
				return results, ctx.Err()
			}
			return results, ErrProbeFailed
		}
		// Count a successful send even if cancellation interrupts its reply wait
		// (ADR-099, AB-05). Failed or short writes never count as transmitted.
		results = append(results, Result{Sequence: uint16(seq), PeerIP: target, Status: StatusTimeout})
		result := &results[len(results)-1]
		buffer := make([]byte, maxReplyPacketBytes+1)
		for {
			if err := ctx.Err(); err != nil {
				return results, err
			}
			if !time.Now().Before(deadline) {
				break
			}
			n, from, err := conn.ReadFrom(buffer)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return results, ctxErr
			}
			if err != nil {
				if isTimeout(err) {
					break
				}
				return results, ErrProbeFailed
			}
			if n < 0 || n > maxReplyPacketBytes {
				continue
			}
			source, ok := addrToIP(from)
			if !ok || source != target {
				continue
			}
			reply, err := ParseReply(source, buffer[:n])
			if err != nil || !matches(reply, target, id, uint16(seq), payload[:]) {
				continue
			}
			result.Status = StatusOK
			result.RTT = time.Since(start)
			break
		}
	}
	return results, nil
}

// ParseReply accepts a bounded raw IPv4 packet or raw ICMPv6 payload. Linux
// raw IPv6 sockets omit the outer IPv6 header; when present, only a direct
// ICMPv6 next-header is accepted, so extension chains and fragments are dropped.
func ParseReply(source netip.Addr, packet []byte) (Reply, error) {
	if !validTarget(source) || len(packet) < icmpHeaderBytes || len(packet) > maxReplyPacketBytes {
		return Reply{}, ErrProbeFailed
	}
	if source.Is4() {
		reply, err := parseIPv4Reply(source, packet)
		reply.Source = source
		return reply, err
	}
	reply, err := parseIPv6Reply(source, packet)
	reply.Source = source
	return reply, err
}

func parseIPv4Reply(source netip.Addr, packet []byte) (Reply, error) {
	if len(packet) < ipv4HeaderBytes || packet[0]>>4 != 4 {
		return Reply{}, ErrProbeFailed
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < ipv4HeaderBytes || ihl+icmpHeaderBytes > len(packet) || packet[9] != ipv4ProtocolICMP {
		return Reply{}, ErrProbeFailed
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen != len(packet) || totalLen < ihl+icmpHeaderBytes {
		return Reply{}, ErrProbeFailed
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return Reply{}, ErrProbeFailed
	}
	if !bytes.Equal(packet[12:16], source.AsSlice()) {
		return Reply{}, ErrProbeFailed
	}
	return parseEcho(packet[ihl:totalLen], IPv4, ipv4EchoReply)
}

func parseIPv6Reply(source netip.Addr, packet []byte) (Reply, error) {
	if packet[0]>>4 == 6 {
		if len(packet) < ipv6HeaderBytes+icmpHeaderBytes || packet[6] != ipv6ProtocolICMP {
			return Reply{}, ErrProbeFailed
		}
		payloadLen := int(binary.BigEndian.Uint16(packet[4:6]))
		if ipv6HeaderBytes+payloadLen != len(packet) || !bytes.Equal(packet[8:24], source.AsSlice()) {
			return Reply{}, ErrProbeFailed
		}
		packet = packet[ipv6HeaderBytes:]
	}
	return parseEcho(packet, IPv6, ipv6EchoReply)
}

func parseEcho(packet []byte, family Family, replyType byte) (Reply, error) {
	if len(packet) < icmpHeaderBytes || packet[0] != replyType || packet[1] != 0 {
		return Reply{}, ErrProbeFailed
	}
	return Reply{
		Family:   family,
		ID:       binary.BigEndian.Uint16(packet[4:6]),
		Sequence: binary.BigEndian.Uint16(packet[6:8]),
		Payload:  append([]byte(nil), packet[icmpHeaderBytes:]...),
	}, nil
}

func matches(reply Reply, source netip.Addr, id, sequence uint16, payload []byte) bool {
	family := IPv6
	if source.Is4() {
		family = IPv4
	}
	return reply.Source == source && reply.Family == family && reply.ID == id && reply.Sequence == sequence && bytes.Equal(reply.Payload, payload)
}

func buildRequest(target netip.Addr, id, sequence uint16, payload []byte) []byte {
	typ := byte(ipv6EchoRequest)
	family := IPv6
	if target.Is4() {
		typ = ipv4EchoRequest
		family = IPv4
	}
	packet := make([]byte, icmpHeaderBytes+len(payload))
	packet[0] = typ
	binary.BigEndian.PutUint16(packet[4:6], id)
	binary.BigEndian.PutUint16(packet[6:8], sequence)
	copy(packet[icmpHeaderBytes:], payload)
	if family == IPv4 {
		binary.BigEndian.PutUint16(packet[2:4], checksum(packet))
	}
	return packet
}

func checksum(packet []byte) uint16 {
	var sum uint32
	for len(packet) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[:2]))
		packet = packet[2:]
	}
	if len(packet) == 1 {
		sum += uint32(packet[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}

func addrToIP(addr net.Addr) (netip.Addr, bool) {
	ip, ok := addr.(*net.IPAddr)
	if !ok || ip == nil {
		return netip.Addr{}, false
	}
	parsed, ok := netip.AddrFromSlice(ip.IP)
	if !ok || ip.Zone != "" {
		return netip.Addr{}, false
	}
	return parsed.Unmap(), true
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout() || errors.Is(err, context.DeadlineExceeded)
}
