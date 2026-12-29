package portmap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/diag"
)

const (
	ssdpSearchTarget      = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	ssdpDefaultRetryDelay = 500 * time.Millisecond
	ssdpDefaultTimeout    = 3 * time.Second
	ssdpMaxDatagram       = 2048
	ssdpMaxDatagrams      = 32
	ssdpMaxLocationLen    = 512
	ssdpDefaultPort       = 80
)

var (
	ssdpDefaultSearch = netip.MustParseAddrPort("239.255.255.250:1900")
	errSSDPInvalid    = errors.New("portmap: invalid ssdp answer")
)

type ssdpLocation struct {
	url  *url.URL
	port uint16
}

func (ssdpLocation) String() string             { return diag.Redacted }
func (ssdpLocation) GoString() string           { return diag.Redacted }
func (ssdpLocation) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (ssdpLocation) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

func ssdpBuildSearch(search netip.AddrPort) []byte {
	var b bytes.Buffer
	b.WriteString("M-SEARCH * HTTP/1.1\r\n")
	b.WriteString("HOST: ")
	b.WriteString(search.String())
	b.WriteString("\r\n")
	b.WriteString("MAN: \"ssdp:discover\"\r\n")
	b.WriteString("MX: 1\r\n")
	b.WriteString("ST: ")
	b.WriteString(ssdpSearchTarget)
	b.WriteString("\r\n\r\n")
	return b.Bytes()
}

func ssdpHasControl(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ssdpParseAnswer parses a single SSDP response datagram and accepts only an
// http LOCATION pointing to the numeric IPv4 gateway address (AB-04, AB-07).
func ssdpParseAnswer(raw []byte, gateway netip.Addr) (ssdpLocation, error) {
	if !gateway.Is4() || len(raw) == 0 || len(raw) > ssdpMaxDatagram {
		return ssdpLocation{}, errSSDPInvalid
	}
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if end < 0 {
		return ssdpLocation{}, errSSDPInvalid
	}
	lines := strings.Split(string(raw[:end]), "\r\n")
	if len(lines) < 2 {
		return ssdpLocation{}, errSSDPInvalid
	}
	for _, line := range lines {
		if ssdpHasControl(line) {
			return ssdpLocation{}, errSSDPInvalid
		}
	}
	status := lines[0]
	if status != "HTTP/1.1 200" && !strings.HasPrefix(status, "HTTP/1.1 200 ") {
		return ssdpLocation{}, errSSDPInvalid
	}

	var locRaw string
	locCount := 0
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.ContainsAny(name, " ") {
			return ssdpLocation{}, errSSDPInvalid
		}
		if strings.EqualFold(name, "LOCATION") {
			locCount++
			if locCount > 1 {
				return ssdpLocation{}, errSSDPInvalid
			}
			locRaw = strings.Trim(value, " ")
		}
	}
	if locCount != 1 {
		return ssdpLocation{}, errSSDPInvalid
	}
	return ssdpParseLocation(locRaw, gateway)
}

func ssdpParseLocation(raw string, gateway netip.Addr) (ssdpLocation, error) {
	if len(raw) == 0 || len(raw) > ssdpMaxLocationLen || ssdpHasControl(raw) {
		return ssdpLocation{}, errSSDPInvalid
	}
	if strings.Contains(raw, "#") {
		return ssdpLocation{}, errSSDPInvalid
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ssdpLocation{}, errSSDPInvalid
	}
	if u.Scheme != "http" || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return ssdpLocation{}, errSSDPInvalid
	}
	if strings.Contains(u.Host, "@") || strings.HasPrefix(u.Host, "[") {
		return ssdpLocation{}, errSSDPInvalid
	}
	if len(u.String()) > ssdpMaxLocationLen || ssdpHasControl(u.String()) {
		return ssdpLocation{}, errSSDPInvalid
	}
	host, port, err := ssdpLocationHostPort(u)
	if err != nil || host != gateway {
		return ssdpLocation{}, errSSDPInvalid
	}
	return ssdpLocation{url: u, port: port}, nil
}

func ssdpLocationHostPort(u *url.URL) (netip.Addr, uint16, error) {
	if u == nil || strings.HasPrefix(u.Host, "[") || strings.Contains(u.Host, "@") {
		return netip.Addr{}, 0, errSSDPInvalid
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil || !host.Is4() {
		return netip.Addr{}, 0, errSSDPInvalid
	}
	portStr := u.Port()
	if portStr == "" {
		if strings.Contains(u.Host, ":") {
			return netip.Addr{}, 0, errSSDPInvalid
		}
		return host, ssdpDefaultPort, nil
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 || strconv.FormatUint(p, 10) != portStr {
		return netip.Addr{}, 0, errSSDPInvalid
	}
	return host, uint16(p), nil
}

func ssdpDiscover(ctx context.Context, r Request, search netip.AddrPort, retryDelay, totalTimeout time.Duration) (ssdpLocation, error) {
	if !search.IsValid() || !search.Addr().Is4() {
		return ssdpLocation{}, ErrNotOffered
	}
	sctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	// Unconnected UDP4 socket so answers can come from any port on Request.Gateway.
	listen := net.ListenConfig{Control: bypass.Control}
	packets, err := listen.ListenPacket(sctx, "udp4", netip.AddrPortFrom(r.Source, 0).String())
	if err != nil {
		return ssdpLocation{}, ErrNotOffered
	}
	defer func() { _ = packets.Close() }()
	conn, ok := packets.(*net.UDPConn)
	if !ok {
		return ssdpLocation{}, ErrNotOffered
	}

	// Join cancellation helper before closing conn so no goroutine survives.
	done := make(chan struct{})
	stop := context.AfterFunc(sctx, func() {
		defer close(done)
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()

	deadline, _ := sctx.Deadline()
	probe := ssdpBuildSearch(search)

	if err := conn.SetWriteDeadline(deadline); err != nil {
		return ssdpLocation{}, ErrNotOffered
	}
	if _, err := conn.WriteToUDPAddrPort(probe, search); err != nil {
		if ctx.Err() != nil {
			return ssdpLocation{}, ctx.Err()
		}
		return ssdpLocation{}, ErrNotOffered
	}

	nextSend := time.Now().Add(retryDelay)
	sentSecond := !nextSend.Before(deadline)
	buf := make([]byte, ssdpMaxDatagram+1)

	for received := 0; received < ssdpMaxDatagrams; {
		if !sentSecond && !time.Now().Before(nextSend) {
			if sctx.Err() != nil {
				break
			}
			// Best-effort retry; keep listening for replies to the first probe.
			_, _ = conn.WriteToUDPAddrPort(probe, search)
			sentSecond = true
		}

		readDeadline := deadline
		if !sentSecond && nextSend.Before(readDeadline) {
			readDeadline = nextSend
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			break
		}

		n, from, rerr := conn.ReadFromUDPAddrPort(buf)
		if rerr != nil {
			if sctx.Err() != nil {
				break
			}
			var nerr net.Error
			if errors.As(rerr, &nerr) && nerr.Timeout() {
				continue
			}
			// On Windows, datagrams larger than buf return WSAEMSGSIZE; count and continue.
			received++
			continue
		}

		received++
		if n > ssdpMaxDatagram || from.Addr() != r.Gateway {
			continue
		}
		loc, perr := ssdpParseAnswer(buf[:n], r.Gateway)
		if perr != nil {
			continue
		}
		return loc, nil
	}

	if err := ctx.Err(); err != nil {
		return ssdpLocation{}, err
	}
	return ssdpLocation{}, ErrNotOffered
}
