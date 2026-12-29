package portmap

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/agent/bypass"
)

// udpServerPort is the port of PCP and NAT-PMP routers.
const udpServerPort = 5351

// udpSchedule holds the send times; the last value ends the exchange (ADR-187).
var udpSchedule = [...]time.Duration{0, 250 * time.Millisecond, 750 * time.Millisecond, 1750 * time.Millisecond}

func udpValidRequest(r Request) bool {
	return r.Gateway.Is4() && r.Source.Is4() && r.Port != 0
}

func udpPort(port uint16) uint16 {
	if port == 0 {
		return udpServerPort
	}
	return port
}

// udpExchange sends packet to the router until accept takes an answer of at most
// limit bytes. The connected socket drops datagrams of other senders (AB-07).
func udpExchange(ctx context.Context, r Request, port uint16, packet []byte, limit int, accept func([]byte) bool) error {
	dialer := net.Dialer{Control: bypass.Control, LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.Source, 0))}
	conn, err := dialer.DialContext(ctx, "udp4", netip.AddrPortFrom(r.Gateway, port).String())
	if err != nil {
		return udpFailure(ctx)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	start := time.Now()
	buf := make([]byte, limit+1) // one more byte shows an oversized answer
	for i := range len(udpSchedule) - 1 {
		if _, err := conn.Write(packet); err != nil {
			return udpFailure(ctx)
		}
		if err := conn.SetReadDeadline(start.Add(udpSchedule[i+1])); err != nil {
			return udpFailure(ctx)
		}
		for {
			n, err := conn.Read(buf)
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				break
			}
			if err != nil && n == 0 {
				return udpFailure(ctx) // for example ICMP port unreachable
			}
			if n <= limit && accept(buf[:n]) {
				return nil
			}
		}
	}
	return udpFailure(ctx)
}

// udpFailure hides the network error, which holds addresses (AB-21).
func udpFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrNotOffered
}
