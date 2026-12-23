package portmap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

func ssdpTestPacket(status, loc string, extra ...string) []byte {
	var b bytes.Buffer
	b.WriteString(status)
	b.WriteString("\r\n")
	if loc != "" {
		b.WriteString("LOCATION: ")
		b.WriteString(loc)
		b.WriteString("\r\n")
	}
	for _, h := range extra {
		b.WriteString(h)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

func TestSSDPParseAnswerValid(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")

	cases := []struct {
		name     string
		raw      []byte
		wantPort uint16
		wantURL  string
	}{
		{
			name:     "explicit port",
			raw:      ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:5000/rootDesc.xml", "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1"),
			wantPort: 5000,
			wantURL:  "http://127.0.0.1:5000/rootDesc.xml",
		},
		{
			name:     "default port",
			raw:      ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1/desc.xml"),
			wantPort: 80,
			wantURL:  "http://127.0.0.1/desc.xml",
		},
		{
			name:     "lowercase header",
			raw:      []byte("HTTP/1.1 200 OK\r\nlocation: http://127.0.0.1:1901/igd.xml\r\n\r\n"),
			wantPort: 1901,
			wantURL:  "http://127.0.0.1:1901/igd.xml",
		},
		{
			name:     "mixed case header without reason phrase",
			raw:      []byte("HTTP/1.1 200\r\nLoCaTiOn:   http://127.0.0.1:49152/a.xml   \r\n\r\n"),
			wantPort: 49152,
			wantURL:  "http://127.0.0.1:49152/a.xml",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loc, err := ssdpParseAnswer(tc.raw, gw)
			if err != nil {
				t.Fatalf("ssdpParseAnswer returned unexpected error: %v", err)
			}
			if loc.port != tc.wantPort {
				t.Fatalf("port = %d, want %d", loc.port, tc.wantPort)
			}
			if loc.url.String() != tc.wantURL {
				t.Fatalf("url = %q, want %q", loc.url.String(), tc.wantURL)
			}
			if got := loc.String(); got != diag.Redacted {
				t.Fatalf("String() = %q, want %q", got, diag.Redacted)
			}
		})
	}
}

func TestSSDPParseAnswerRejects(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	longPath := "/" + strings.Repeat("a", ssdpMaxLocationLen)

	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "empty", raw: nil},
		{name: "oversized", raw: append(ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/x"), bytes.Repeat([]byte("a"), ssdpMaxDatagram)...)},
		{name: "http 1.0", raw: ssdpTestPacket("HTTP/1.0 200 OK", "http://127.0.0.1:8080/x")},
		{name: "status 201", raw: ssdpTestPacket("HTTP/1.1 201 Created", "http://127.0.0.1:8080/x")},
		{name: "status 2000", raw: ssdpTestPacket("HTTP/1.1 2000 OK", "http://127.0.0.1:8080/x")},
		{name: "missing location", raw: ssdpTestPacket("HTTP/1.1 200 OK", "", "SERVER: test")},
		{name: "duplicate location", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/a", "location: http://127.0.0.1:8080/b")},
		{name: "control char nul", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/a\x00b")},
		{name: "control char tab in header", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/a", "EXT:\tvalue")},
		{name: "control char del", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/a\x7fb")},
		{name: "bare lf", raw: []byte("HTTP/1.1 200 OK\nLOCATION: http://127.0.0.1:8080/a\n\n")},
		{name: "no header terminator", raw: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:8080/a\r\n")},
		{name: "hostname", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://router.local:8080/desc.xml")},
		{name: "other address", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.2:8080/desc.xml")},
		{name: "https", raw: ssdpTestPacket("HTTP/1.1 200 OK", "https://127.0.0.1:8080/desc.xml")},
		{name: "user info", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://user:pass@127.0.0.1:8080/desc.xml")},
		{name: "empty user info", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://@127.0.0.1:8080/desc.xml")},
		{name: "fragment", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/desc.xml#frag")},
		{name: "empty fragment", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/desc.xml#")},
		{name: "too long location", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080"+longPath)},
		{name: "port zero", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:0/desc.xml")},
		{name: "empty port colon", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:/desc.xml")},
		{name: "port too high", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:70000/desc.xml")},
		{name: "port leading zero", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:0080/desc.xml")},
		{name: "ipv6 host", raw: ssdpTestPacket("HTTP/1.1 200 OK", "http://[::1]:8080/desc.xml")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ssdpParseAnswer(tc.raw, gw); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestSSDPBuildSearch(t *testing.T) {
	target := netip.MustParseAddrPort("127.0.0.1:19001")
	msg := string(ssdpBuildSearch(target))
	for _, want := range []string{
		"M-SEARCH * HTTP/1.1\r\n",
		"HOST: 127.0.0.1:19001\r\n",
		"MAN: \"ssdp:discover\"\r\n",
		"MX: 1\r\n",
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
		"\r\n\r\n",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("M-SEARCH missing %q in %q", want, msg)
		}
	}
}

func TestSSDPDiscoverSilenceSendsTwice(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = srv.Close() }()

	probes := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, rerr := srv.ReadFromUDPAddrPort(buf)
			if rerr != nil {
				return
			}
			probes <- string(buf[:n])
		}
	}()

	gw := netip.MustParseAddr("127.0.0.1")
	r := Request{Gateway: gw, Source: gw, Port: 51820}
	search := srv.LocalAddr().(*net.UDPAddr).AddrPort()

	_, derr := ssdpDiscover(context.Background(), r, search, 30*time.Millisecond, 150*time.Millisecond)
	_ = srv.Close()
	<-done

	if !errors.Is(derr, ErrNotOffered) {
		t.Fatalf("err = %v, want ErrNotOffered", derr)
	}
	if len(probes) != 2 {
		t.Fatalf("got %d M-SEARCH probes, want 2", len(probes))
	}
}

func TestSSDPDiscoverCancel(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	gotProbe := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, rerr := srv.ReadFromUDPAddrPort(buf); rerr == nil {
			gotProbe <- struct{}{}
			cancel()
		}
	}()

	gw := netip.MustParseAddr("127.0.0.1")
	r := Request{Gateway: gw, Source: gw, Port: 51820}
	search := srv.LocalAddr().(*net.UDPAddr).AddrPort()

	_, derr := ssdpDiscover(ctx, r, search, 500*time.Millisecond, 3*time.Second)
	<-done
	if !errors.Is(derr, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", derr)
	}
	select {
	case <-gotProbe:
	default:
		t.Fatal("probe was not received before return")
	}
}

func TestSSDPDiscoverIgnoresOtherSender(t *testing.T) {
	spoof, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 0})
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2 on this host: %v", err)
	}
	defer func() { _ = spoof.Close() }()

	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = srv.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, from, rerr := srv.ReadFromUDPAddrPort(buf)
		if rerr != nil {
			return
		}
		reply := ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:8080/desc.xml")
		_, _ = spoof.WriteToUDPAddrPort(reply, from)
	}()

	gw := netip.MustParseAddr("127.0.0.1")
	r := Request{Gateway: gw, Source: gw, Port: 51820}
	search := srv.LocalAddr().(*net.UDPAddr).AddrPort()

	_, derr := ssdpDiscover(context.Background(), r, search, 40*time.Millisecond, 180*time.Millisecond)
	_ = srv.Close()
	<-done

	if !errors.Is(derr, ErrNotOffered) {
		t.Fatalf("err = %v, want ErrNotOffered (spoofed sender must be ignored)", derr)
	}
}

func FuzzParseSSDPAnswer(f *testing.F) {
	gw := netip.MustParseAddr("127.0.0.1")
	f.Add(ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1:5000/rootDesc.xml"))
	f.Add(ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1/desc.xml", "location: http://127.0.0.1/other.xml"))
	f.Add(ssdpTestPacket("HTTP/1.1 200 OK", "https://127.0.0.1:5000/desc.xml"))
	f.Add(ssdpTestPacket("HTTP/1.1 200 OK", "http://router.local/desc.xml"))
	f.Add(ssdpTestPacket("HTTP/1.1 200 OK", "http://user@127.0.0.1/desc.xml"))
	f.Add(ssdpTestPacket("HTTP/1.1 200 OK", "http://127.0.0.1/desc.xml#frag"))
	f.Add([]byte("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1/a\x00b\r\n\r\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		loc, err := ssdpParseAnswer(data, gw)
		if err != nil {
			return
		}
		if len(data) > ssdpMaxDatagram {
			t.Fatalf("accepted datagram of length %d > %d", len(data), ssdpMaxDatagram)
		}
		s := loc.url.String()
		if len(s) == 0 || len(s) > ssdpMaxLocationLen {
			t.Fatalf("invalid location length %d", len(s))
		}
		if loc.url.Scheme != "http" {
			t.Fatalf("unexpected scheme %q", loc.url.Scheme)
		}
		if loc.url.User != nil {
			t.Fatal("accepted user info")
		}
		if strings.Contains(s, "#") {
			t.Fatal("accepted fragment")
		}
		host, perr := netip.ParseAddr(loc.url.Hostname())
		if perr != nil || !host.Is4() || host != gw {
			t.Fatalf("unexpected host %q", loc.url.Hostname())
		}
		if loc.port == 0 {
			t.Fatal("accepted port 0")
		}
		for i := range len(s) {
			if s[i] < 0x20 || s[i] == 0x7f {
				t.Fatalf("control character at %d in %q", i, s)
			}
		}
		if fmt.Sprint(loc) != diag.Redacted {
			t.Fatal("ssdpLocation must format as redacted")
		}
	})
}
