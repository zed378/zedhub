package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/dnsconf"
	"golang.org/x/net/dns/dnsmessage"
)

func mustStartServer(t *testing.T, opts Options) *Server {
	t.Helper()
	return mustStartServerAt(t, opts, nil)
}

func mustStartServerAt(t *testing.T, opts Options, now func() time.Time) *Server {
	t.Helper()
	if !opts.Listen.IsValid() {
		opts.Listen = netip.MustParseAddrPort("127.0.0.1:0")
	}
	s, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if now != nil {
		s.setClock(now)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func buildTestQuery(t testing.TB, id uint16, name string, qType dnsmessage.Type, qClass dnsmessage.Class, rd bool, ednsSize int) []byte {
	t.Helper()
	qName, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               id,
		RecursionDesired: rd,
	})
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("StartQuestions: %v", err)
	}
	if err := b.Question(dnsmessage.Question{Name: qName, Type: qType, Class: qClass}); err != nil {
		t.Fatalf("Question: %v", err)
	}
	if ednsSize > 0 {
		if err := b.StartAdditionals(); err != nil {
			t.Fatalf("StartAdditionals: %v", err)
		}
		var rh dnsmessage.ResourceHeader
		if err := rh.SetEDNS0(ednsSize, dnsmessage.RCodeSuccess, false); err != nil {
			t.Fatalf("SetEDNS0: %v", err)
		}
		if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
			t.Fatalf("OPTResource: %v", err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return out
}

func exchangeUDPClient(t *testing.T, addr netip.AddrPort, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr.String(), time.Second)
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatalf("udp deadline: %v", err)
	}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, maxTCPMessageBytes)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	return buf[:n]
}

func exchangeTCPClient(t *testing.T, addr netip.AddrPort, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr.String(), time.Second)
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatalf("tcp deadline: %v", err)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pkt)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		t.Fatalf("tcp write len: %v", err)
	}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("tcp write body: %v", err)
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("tcp read len: %v", err)
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	out := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, out); err != nil {
		t.Fatalf("tcp read body: %v", err)
	}
	return out
}

func unpackMsg(t *testing.T, raw []byte) dnsmessage.Message {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	return msg
}

func startFakeUDPUpstream(t *testing.T, handler func(raw []byte) []byte) (netip.AddrPort, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("fake udp listen: %v", err)
	}
	var count atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			count.Add(1)
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			if resp := handler(pkt); len(resp) > 0 {
				_, _ = conn.WriteToUDPAddrPort(resp, src)
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	ap := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), &count
}

func replyWithA(raw []byte, ip [4]byte, ttl uint32) []byte {
	var req dnsmessage.Message
	if err := req.Unpack(raw); err != nil || len(req.Questions) != 1 {
		return nil
	}
	q := req.Questions[0]
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{
		Name:  q.Name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
		TTL:   ttl,
	}, dnsmessage.AResource{A: ip})
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func replyWithManyTXT(raw []byte, count int, ttl uint32) []byte {
	var req dnsmessage.Message
	if err := req.Unpack(raw); err != nil || len(req.Questions) != 1 {
		return nil
	}
	q := req.Questions[0]
	payload := strings.Repeat("x", 100)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	for range count {
		_ = b.TXTResource(dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  dnsmessage.TypeTXT,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		}, dnsmessage.TXTResource{TXT: []string{payload}})
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func replyWithNXDOMAIN(raw []byte, ttl uint32) []byte {
	var req dnsmessage.Message
	if err := req.Unpack(raw); err != nil || len(req.Questions) != 1 {
		return nil
	}
	q := req.Questions[0]
	soaName := dnsmessage.MustNewName("example.")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeNameError,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAuthorities()
	_ = b.SOAResource(dnsmessage.ResourceHeader{
		Name:  soaName,
		Type:  dnsmessage.TypeSOA,
		Class: dnsmessage.ClassINET,
		TTL:   ttl,
	}, dnsmessage.SOAResource{
		NS:     soaName,
		MBox:   dnsmessage.MustNewName("hostmaster.example."),
		Serial: 1,
		MinTTL: ttl,
	})
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func stripIDAndQuestion(t *testing.T, raw []byte) []byte {
	t.Helper()
	if len(raw) < dnsHeaderLen {
		t.Fatalf("short response: %d", len(raw))
	}
	next, _, ok := skipName(raw, dnsHeaderLen, false)
	if !ok || next+4 > len(raw) {
		t.Fatalf("bad question in response")
	}
	out := make([]byte, 0, len(raw)-2-(next+4-dnsHeaderLen))
	out = append(out, raw[2:dnsHeaderLen]...)
	out = append(out, raw[next+4:]...)
	return out
}

func TestDNSInternalResolution_AAAAPTR(t *testing.T) {
	s := mustStartServer(t, Options{})
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("fd00:1234::/48"),
		},
		Hosts: []Host{
			{Name: "web", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00:1234::2")}},
			{Name: "v4only", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.3")}},
			{Name: "bad_name", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.4")}},
		},
	})

	cases := []struct {
		name      string
		qName     string
		qType     dnsmessage.Type
		wantRCode dnsmessage.RCode
		wantAns   int
		wantAuth  int
		wantA     [4]byte
		wantAAAA  [16]byte
		wantPTR   string
		useTCP    bool
	}{
		{
			name:      "A case-insensitive",
			qName:     "WeB.TeAm.ZeDhUb.InTeRnAl.",
			qType:     dnsmessage.TypeA,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAns:   1,
			wantA:     [4]byte{100, 64, 0, 2},
		},
		{
			name:      "A over TCP",
			qName:     "web.team.zedhub.internal.",
			qType:     dnsmessage.TypeA,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAns:   1,
			wantA:     [4]byte{100, 64, 0, 2},
			useTCP:    true,
		},
		{
			name:      "AAAA",
			qName:     "web.team.zedhub.internal.",
			qType:     dnsmessage.TypeAAAA,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAns:   1,
			wantAAAA:  netip.MustParseAddr("fd00:1234::2").As16(),
		},
		{
			name:      "PTR IPv4",
			qName:     "2.0.64.100.in-addr.arpa.",
			qType:     dnsmessage.TypePTR,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAns:   1,
			wantPTR:   "web.team.zedhub.internal.",
		},
		{
			name:      "PTR IPv6",
			qName:     "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.4.3.2.1.0.0.d.f.ip6.arpa.",
			qType:     dnsmessage.TypePTR,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAns:   1,
			wantPTR:   "web.team.zedhub.internal.",
		},
		{
			name:      "AAAA missing on v4-only host gives NODATA with SOA",
			qName:     "v4only.team.zedhub.internal.",
			qType:     dnsmessage.TypeAAAA,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAuth:  1,
		},
		{
			name:      "TXT on existing host gives NODATA with SOA",
			qName:     "web.team.zedhub.internal.",
			qType:     dnsmessage.TypeTXT,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAuth:  1,
		},
		{
			name:      "A on existing reverse name gives NODATA with SOA",
			qName:     "2.0.64.100.in-addr.arpa.",
			qType:     dnsmessage.TypeA,
			wantRCode: dnsmessage.RCodeSuccess,
			wantAuth:  1,
		},
		{
			name:      "empty non-terminal base domain",
			qName:     "zedhub.internal.",
			qType:     dnsmessage.TypeA,
			wantRCode: dnsmessage.RCodeSuccess,
		},
		{
			name:      "empty non-terminal network domain",
			qName:     "team.zedhub.internal.",
			qType:     dnsmessage.TypeA,
			wantRCode: dnsmessage.RCodeSuccess,
		},
		{
			name:      "invalid label host gets no name",
			qName:     "bad_name.team.zedhub.internal.",
			qType:     dnsmessage.TypeA,
			wantRCode: dnsmessage.RCodeNameError,
			wantAuth:  1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := buildTestQuery(t, 0x1010, tc.qName, tc.qType, dnsmessage.ClassINET, true, 0)
			var raw []byte
			if tc.useTCP {
				raw = exchangeTCPClient(t, s.Addr(), req)
			} else {
				raw = exchangeUDPClient(t, s.Addr(), req)
			}
			msg := unpackMsg(t, raw)
			if msg.RCode != tc.wantRCode {
				t.Fatalf("rcode = %v, want %v", msg.RCode, tc.wantRCode)
			}
			if !msg.RecursionDesired || !msg.RecursionAvailable {
				t.Fatalf("RD=%v RA=%v, want both true", msg.RecursionDesired, msg.RecursionAvailable)
			}
			if len(msg.Answers) != tc.wantAns {
				t.Fatalf("answers = %d, want %d", len(msg.Answers), tc.wantAns)
			}
			if len(msg.Authorities) != tc.wantAuth {
				t.Fatalf("authorities = %d, want %d", len(msg.Authorities), tc.wantAuth)
			}
			if tc.wantAns == 1 {
				ans := msg.Answers[0]
				if ans.Header.TTL != internalTTL {
					t.Fatalf("ttl = %d, want %d", ans.Header.TTL, internalTTL)
				}
				switch tc.qType {
				case dnsmessage.TypeA:
					if a := ans.Body.(*dnsmessage.AResource).A; a != tc.wantA {
						t.Fatalf("A = %v, want %v", a, tc.wantA)
					}
				case dnsmessage.TypeAAAA:
					if a := ans.Body.(*dnsmessage.AAAAResource).AAAA; a != tc.wantAAAA {
						t.Fatalf("AAAA = %v, want %v", a, tc.wantAAAA)
					}
				case dnsmessage.TypePTR:
					if p := ans.Body.(*dnsmessage.PTRResource).PTR.String(); p != tc.wantPTR {
						t.Fatalf("PTR = %q, want %q", p, tc.wantPTR)
					}
				}
			}
			if tc.wantAuth == 1 {
				if msg.Authorities[0].Header.Type != dnsmessage.TypeSOA {
					t.Fatalf("authority type = %v, want SOA", msg.Authorities[0].Header.Type)
				}
			}
		})
	}
}

func TestAB12_DNSHiddenMatchesMissing(t *testing.T) {
	s := mustStartServer(t, Options{})
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay:     []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		Hosts:       []Host{{Name: "visible", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}}},
	})

	pairs := []struct {
		name string
		a, b string
		edns int
	}{
		{name: "hidden vs missing same len", a: "hiddenn.team.zedhub.internal.", b: "missing.team.zedhub.internal."},
		{name: "short vs long", a: "a.team.zedhub.internal.", b: "averylongmissingnode.team.zedhub.internal."},
		{name: "foreign network vs missing", a: "web.other.zedhub.internal.", b: "x.other.zedhub.internal."},
		{name: "with EDNS0", a: "a.team.zedhub.internal.", b: "longer.team.zedhub.internal.", edns: 1232},
	}

	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			ra := exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 1, tc.a, dnsmessage.TypeA, dnsmessage.ClassINET, true, tc.edns))
			rb := exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 2, tc.b, dnsmessage.TypeA, dnsmessage.ClassINET, true, tc.edns))
			ma := unpackMsg(t, ra)
			mb := unpackMsg(t, rb)
			if ma.RCode != dnsmessage.RCodeNameError || mb.RCode != dnsmessage.RCodeNameError {
				t.Fatalf("expected NXDOMAIN, got %v and %v", ma.RCode, mb.RCode)
			}
			ba := stripIDAndQuestion(t, ra)
			bb := stripIDAndQuestion(t, rb)
			if !bytes.Equal(ba, bb) {
				t.Fatalf("hidden and missing NXDOMAIN differ outside ID and question:\n%x\n%x", ba, bb)
			}
		})
	}
}

func TestAB12_ReverseHiddenReturnsNXDOMAIN(t *testing.T) {
	prevAddr, prevCount := startFakeUDPUpstream(t, func(raw []byte) []byte {
		return replyWithA(raw, [4]byte{192, 0, 2, 1}, 30)
	})
	s := mustStartServer(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{prevAddr} },
	})
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("fd00:1234::/48"),
		},
		Hosts: []Host{{Name: "alpha", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.10")}}},
	})

	localCases := []string{
		"20.0.64.100.in-addr.arpa.",
		"0.64.100.in-addr.arpa.",
		"64.100.in-addr.arpa.",
		"foo.64.100.in-addr.arpa.",
		"0.0.0.0.4.3.2.1.0.0.d.f.ip6.arpa.",
		"9.9.9.9.0.0.0.0.4.3.2.1.0.0.d.f.ip6.arpa.",
	}
	for _, name := range localCases {
		raw := exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 7, name, dnsmessage.TypePTR, dnsmessage.ClassINET, true, 0))
		msg := unpackMsg(t, raw)
		if msg.RCode != dnsmessage.RCodeNameError {
			t.Fatalf("%s: rcode = %v, want NXDOMAIN", name, msg.RCode)
		}
	}
	if prevCount.Load() != 0 {
		t.Fatalf("overlay reverse leaked to upstream: %d queries", prevCount.Load())
	}

	outsideCases := []string{
		"1.0.0.10.in-addr.arpa.",
		"100.in-addr.arpa.",
		"4.3.2.1.0.0.d.f.ip6.arpa.",
	}
	for _, name := range outsideCases {
		raw := exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 8, name, dnsmessage.TypePTR, dnsmessage.ClassINET, true, 0))
		msg := unpackMsg(t, raw)
		if msg.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("%s: rcode = %v, want NOERROR from upstream", name, msg.RCode)
		}
	}
	if prevCount.Load() != int64(len(outsideCases)) {
		t.Fatalf("upstream count = %d, want %d", prevCount.Load(), len(outsideCases))
	}
}

func TestAB12_RenameAndRemovalDropOldName(t *testing.T) {
	prevAddr, prevCount := startFakeUDPUpstream(t, func(raw []byte) []byte {
		return replyWithA(raw, [4]byte{192, 0, 2, 9}, 30)
	})
	s := mustStartServer(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{prevAddr} },
	})

	addr := netip.MustParseAddr("100.64.0.5")
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay:     []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		Hosts:       []Host{{Name: "oldname", Addrs: []netip.Addr{addr}}},
	})
	if msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 1, "oldname.team.zedhub.internal.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0))); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("oldname before rename: %v", msg.RCode)
	}

	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay:     []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		Hosts:       []Host{{Name: "newname", Addrs: []netip.Addr{addr}}},
	})
	if msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 2, "oldname.team.zedhub.internal.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0))); msg.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("oldname after rename: %v, want NXDOMAIN", msg.RCode)
	}
	if msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 3, "newname.team.zedhub.internal.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0))); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("newname after rename: %v, want NOERROR", msg.RCode)
	}
	if msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 4, "5.0.64.100.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.ClassINET, true, 0))); len(msg.Answers) != 1 || msg.Answers[0].Body.(*dnsmessage.PTRResource).PTR.String() != "newname.team.zedhub.internal." {
		t.Fatalf("PTR after rename unexpected: %+v", msg.Answers)
	}

	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay:     []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
	})
	if msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 5, "newname.team.zedhub.internal.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0))); msg.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("newname after removal: %v, want NXDOMAIN", msg.RCode)
	}
	if msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 6, "5.0.64.100.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.ClassINET, true, 0))); msg.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("PTR after removal: %v, want NXDOMAIN", msg.RCode)
	}
	if prevCount.Load() != 0 {
		t.Fatalf("private names leaked upstream: %d", prevCount.Load())
	}

	s.Set(nil)
	if msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 7, "newname.team.zedhub.internal.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0))); msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("after Set(nil) expected Previous forwarding, got %v", msg.RCode)
	}
	if prevCount.Load() != 1 {
		t.Fatalf("expected 1 upstream query after Set(nil), got %d", prevCount.Load())
	}
}

func TestAB17_PrivateNamesNeverForwarded(t *testing.T) {
	prevAddr, prevCount := startFakeUDPUpstream(t, func(raw []byte) []byte {
		return replyWithA(raw, [4]byte{192, 0, 2, 1}, 30)
	})
	s := mustStartServer(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{prevAddr} },
	})
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay:     []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		Hosts:       []Host{{Name: "web", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}}},
	})

	names := []string{
		"web.team.zedhub.internal.",
		"hidden.team.zedhub.internal.",
		"peer.other.zedhub.internal.",
		"ZEDHUB.INTERNAL.",
		"9.0.64.100.in-addr.arpa.",
		"64.100.in-addr.arpa.",
	}
	for _, n := range names {
		for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypePTR, dnsmessage.TypeTXT} {
			_ = exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 11, n, qt, dnsmessage.ClassINET, true, 0))
		}
	}
	if prevCount.Load() != 0 {
		t.Fatalf("private names reached upstream: %d queries", prevCount.Load())
	}
}

func TestAB17_SplitFailureNoFallback(t *testing.T) {
	prevAddr, prevCount := startFakeUDPUpstream(t, func(raw []byte) []byte {
		return replyWithA(raw, [4]byte{192, 0, 2, 42}, 30)
	})
	deadConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve dead port: %v", err)
	}
	deadAddr := deadConn.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = deadConn.Close()

	var mu sync.Mutex
	reasons := make(map[string]int)
	s := mustStartServer(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{prevAddr} },
		Observe: func(reason string) {
			mu.Lock()
			reasons[reason]++
			mu.Unlock()
		},
	})
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Routes: []dnsconf.Route{
			{Domain: "corp.example", Servers: []string{deadAddr.String()}},
		},
	})

	msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 1, "app.corp.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)))
	if msg.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("split failure rcode = %v, want SERVFAIL", msg.RCode)
	}
	if prevCount.Load() != 0 {
		t.Fatalf("split failure fell back to previous resolver: %d", prevCount.Load())
	}
	mu.Lock()
	failed := reasons[ReasonUpstreamFailed]
	mu.Unlock()
	if failed == 0 {
		t.Fatalf("expected Observe(%s)", ReasonUpstreamFailed)
	}

	okMsg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 2, "public.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)))
	if okMsg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("public query rcode = %v, want NOERROR", okMsg.RCode)
	}
	if prevCount.Load() != 1 {
		t.Fatalf("expected 1 previous query, got %d", prevCount.Load())
	}
}

func TestAB17_LoopPrevention(t *testing.T) {
	liveAddr, liveCount := startFakeUDPUpstream(t, func(raw []byte) []byte {
		return replyWithA(raw, [4]byte{198, 51, 100, 1}, 30)
	})

	t.Run("only self returns SERVFAIL", func(t *testing.T) {
		var seen atomic.Int64
		var self atomic.Pointer[Server]
		s := mustStartServer(t, Options{
			Previous: func() []netip.AddrPort { return []netip.AddrPort{self.Load().Addr()} },
			Observe: func(reason string) {
				if reason == ReasonUpstreamLoop {
					seen.Add(1)
				}
			},
		})
		self.Store(s)
		msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 1, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)))
		if msg.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("rcode = %v, want SERVFAIL", msg.RCode)
		}
		if seen.Load() == 0 {
			t.Fatalf("expected Observe(%s)", ReasonUpstreamLoop)
		}
	})

	t.Run("skips self and uses next", func(t *testing.T) {
		var seen atomic.Int64
		var self atomic.Pointer[Server]
		s := mustStartServer(t, Options{
			Previous: func() []netip.AddrPort { return []netip.AddrPort{self.Load().Addr(), liveAddr} },
			Observe: func(reason string) {
				if reason == ReasonUpstreamLoop {
					seen.Add(1)
				}
			},
		})
		self.Store(s)
		msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 2, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)))
		if msg.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("rcode = %v, want NOERROR", msg.RCode)
		}
		if seen.Load() == 0 || liveCount.Load() != 1 {
			t.Fatalf("seen=%d liveCount=%d, want >0 and 1", seen.Load(), liveCount.Load())
		}
	})
}

func TestDNSSplitLongestSuffix(t *testing.T) {
	upA, _ := startFakeUDPUpstream(t, func(raw []byte) []byte { return replyWithA(raw, [4]byte{10, 0, 0, 1}, 30) })
	upB, _ := startFakeUDPUpstream(t, func(raw []byte) []byte { return replyWithA(raw, [4]byte{10, 0, 0, 2}, 30) })
	upP, _ := startFakeUDPUpstream(t, func(raw []byte) []byte { return replyWithA(raw, [4]byte{10, 0, 0, 3}, 30) })

	s := mustStartServer(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{upP} },
	})
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Routes: []dnsconf.Route{
			{Domain: "example.com", Servers: []string{upA.String()}},
			{Domain: "sub.example.com", Servers: []string{upB.String()}},
		},
	})

	cases := []struct {
		name string
		want [4]byte
	}{
		{"api.example.com.", [4]byte{10, 0, 0, 1}},
		{"api.sub.example.com.", [4]byte{10, 0, 0, 2}},
		{"sub.example.com.", [4]byte{10, 0, 0, 2}},
		{"notsub.example.com.", [4]byte{10, 0, 0, 1}},
		{"notexample.com.", [4]byte{10, 0, 0, 3}},
	}
	for _, tc := range cases {
		msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 5, tc.name, dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)))
		if len(msg.Answers) != 1 || msg.Answers[0].Body.(*dnsmessage.AResource).A != tc.want {
			t.Fatalf("%s: got %+v, want %v", tc.name, msg.Answers, tc.want)
		}
	}
}

func TestAB04_DNSParserBounds(t *testing.T) {
	var malformedCount atomic.Int64
	s := mustStartServer(t, Options{
		Observe: func(reason string) {
			if reason == ReasonMalformed {
				malformedCount.Add(1)
			}
		},
	})
	s.Set(&Config{BaseDomain: "zedhub.internal", NetworkName: "team"})

	valid := buildTestQuery(t, 1, "a.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)
	qrSet := append([]byte(nil), valid...)
	qrSet[2] |= 0x80
	zeroQ := make([]byte, 12)
	twoQ := append([]byte(nil), valid...)
	twoQ[5] = 2
	hasAn := append([]byte(nil), valid...)
	hasAn[7] = 1
	trailing := append(append([]byte(nil), valid...), 0x00)
	over512NoEDNS := make([]byte, 513)
	copy(over512NoEDNS, valid)
	over1232EDNS := make([]byte, 1233)
	copy(over1232EDNS, buildTestQuery(t, 1, "a.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 1232))
	loopPtr := []byte{
		0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		0xC0, 0x0C,
		0, 1, 0, 1,
	}

	malformed := []struct {
		name string
		pkt  []byte
	}{
		{"empty", nil},
		{"short", []byte{1, 2, 3, 4, 5}},
		{"QR set", qrSet},
		{"zero questions", zeroQ},
		{"two questions", twoQ},
		{"answer in query", hasAn},
		{"trailing bytes", trailing},
		{"513 without EDNS", over512NoEDNS},
		{"1233 with EDNS", over1232EDNS},
		{"compression loop", loopPtr},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := s.handleQuery(context.Background(), tc.pkt, true); ok {
				t.Fatalf("expected malformed packet to be dropped")
			}
		})
	}
	if malformedCount.Load() == 0 {
		t.Fatalf("expected Observe(%s)", ReasonMalformed)
	}

	// Non-QUERY opcode -> NOTIMP.
	notImp := append([]byte(nil), valid...)
	notImp[2] = 0x08 // opcode 1
	resp, ok := s.handleQuery(context.Background(), notImp, true)
	if !ok || unpackMsg(t, resp).RCode != dnsmessage.RCodeNotImplemented {
		t.Fatalf("expected NOTIMP")
	}

	// ANY, AXFR, IXFR, and non-IN class -> REFUSED.
	refused := []struct {
		qType  dnsmessage.Type
		qClass dnsmessage.Class
	}{
		{typeANY, dnsmessage.ClassINET},
		{typeAXFR, dnsmessage.ClassINET},
		{typeIXFR, dnsmessage.ClassINET},
		{dnsmessage.TypeA, dnsmessage.ClassCHAOS},
	}
	for _, tc := range refused {
		pkt := buildTestQuery(t, 2, "a.example.", tc.qType, tc.qClass, true, 0)
		resp, ok := s.handleQuery(context.Background(), pkt, true)
		if !ok || unpackMsg(t, resp).RCode != dnsmessage.RCodeRefused {
			t.Fatalf("type=%d class=%d: expected REFUSED", tc.qType, tc.qClass)
		}
	}

	// TCP message length > 4096 must close without reply.
	conn, err := net.DialTimeout("tcp", s.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("tcp dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], maxTCPMessageBytes+1)
	if _, err := conn.Write(lenBuf[:]); err != nil {
		t.Fatalf("tcp write len: %v", err)
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err == nil {
		t.Fatalf("expected closed connection for oversized TCP frame")
	}
}

func TestAB04_DNSNoAmplification(t *testing.T) {
	var txtCount atomic.Int64
	txtCount.Store(8)
	upAddr, _ := startFakeUDPUpstream(t, func(raw []byte) []byte {
		return replyWithManyTXT(raw, int(txtCount.Load()), 30)
	})
	s := mustStartServer(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{upAddr} },
	})

	// No EDNS -> 512 B cap, truncated with zero records.
	raw := exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 1, "big.example.", dnsmessage.TypeTXT, dnsmessage.ClassINET, true, 0))
	if len(raw) > maxUDPAnswerBytes {
		t.Fatalf("non-EDNS answer too large: %d", len(raw))
	}
	msg := unpackMsg(t, raw)
	if !msg.Truncated || len(msg.Answers) != 0 || len(msg.Authorities) != 0 || len(msg.Additionals) != 0 {
		t.Fatalf("expected truncated empty response, got TC=%v an=%d ns=%d ar=%d",
			msg.Truncated, len(msg.Answers), len(msg.Authorities), len(msg.Additionals))
	}

	// Client advertises EDNS 4096 and answer fits inside 1232 B -> full answer.
	raw = exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 2, "mid.example.", dnsmessage.TypeTXT, dnsmessage.ClassINET, true, 4096))
	if len(raw) > maxEDNSUDPBytes {
		t.Fatalf("EDNS answer exceeded 1232: %d", len(raw))
	}
	msg = unpackMsg(t, raw)
	if msg.Truncated || len(msg.Answers) != 8 {
		t.Fatalf("expected 8 TXT answers within 1232 B, got TC=%v an=%d", msg.Truncated, len(msg.Answers))
	}

	// Client advertises EDNS 4096 and answer exceeds 1232 B -> truncated with zero records.
	txtCount.Store(15)
	raw = exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 3, "huge.example.", dnsmessage.TypeTXT, dnsmessage.ClassINET, true, 4096))
	if len(raw) > maxEDNSUDPBytes {
		t.Fatalf("EDNS answer exceeded 1232: %d", len(raw))
	}
	msg = unpackMsg(t, raw)
	if !msg.Truncated || len(msg.Answers) != 0 || len(msg.Authorities) != 0 || len(msg.Additionals) != 0 {
		t.Fatalf("expected truncated empty response over 1232 B, got TC=%v an=%d", msg.Truncated, len(msg.Answers))
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) time.Time {
	c.mu.Lock()
	c.t = c.t.Add(d)
	t := c.t
	c.mu.Unlock()
	return t
}

func TestAB04_DNSRateLimitAndCacheBound(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	var mu sync.Mutex
	obsCount := make(map[string]int)

	var upCount atomic.Int64
	upAddr, _ := startFakeUDPUpstream(t, func(raw []byte) []byte {
		upCount.Add(1)
		if bytes.Contains(raw, []byte("nx")) {
			return replyWithNXDOMAIN(raw, 120)
		}
		return replyWithA(raw, [4]byte{203, 0, 113, 1}, 120)
	})
	s := mustStartServerAt(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{upAddr} },
		Observe: func(reason string) {
			mu.Lock()
			obsCount[reason]++
			mu.Unlock()
		},
	}, clock.now)

	// Total rate limiter: burst 400.
	now := clock.now()
	for range totalRateBurst {
		if !s.totalLimiter.allow(now) {
			t.Fatalf("expected token available inside burst")
		}
	}
	if s.totalLimiter.allow(now) {
		t.Fatalf("expected limiter to reject after burst")
	}
	now = clock.add(10 * time.Millisecond)
	refilled := 0
	for s.totalLimiter.allow(now) {
		refilled++
	}
	if refilled != 2 {
		t.Fatalf("refilled %d tokens after 10ms, want 2", refilled)
	}

	// Observer throttling: once per minute per reason.
	s.emitObserve(ReasonMalformed)
	s.emitObserve(ReasonMalformed)
	clock.add(30 * time.Second)
	s.emitObserve(ReasonMalformed)
	clock.add(31 * time.Second)
	s.emitObserve(ReasonMalformed)
	mu.Lock()
	gotObs := obsCount[ReasonMalformed]
	mu.Unlock()
	if gotObs != 2 {
		t.Fatalf("observer called %d times, want 2", gotObs)
	}

	// Positive cache TTL clamped to 60s and aged on hits.
	pkt := buildTestQuery(t, 1, "pos.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)
	msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), pkt))
	if msg.Answers[0].Header.TTL != 120 {
		t.Fatalf("initial TTL = %d, want 120", msg.Answers[0].Header.TTL)
	}
	clock.add(10 * time.Second)
	msg = unpackMsg(t, exchangeUDPClient(t, s.Addr(), pkt))
	if msg.Answers[0].Header.TTL != 50 {
		t.Fatalf("aged clamped TTL = %d, want 50", msg.Answers[0].Header.TTL)
	}
	if upCount.Load() != 1 {
		t.Fatalf("expected cache hit, upstream count = %d", upCount.Load())
	}
	clock.add(51 * time.Second)
	_ = exchangeUDPClient(t, s.Addr(), pkt)
	if upCount.Load() != 2 {
		t.Fatalf("expected cache expiry after 60s, upstream count = %d", upCount.Load())
	}

	// Negative cache TTL clamped to 15s.
	nxPkt := buildTestQuery(t, 2, "nx.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)
	_ = exchangeUDPClient(t, s.Addr(), nxPkt)
	clock.add(14 * time.Second)
	_ = exchangeUDPClient(t, s.Addr(), nxPkt)
	if upCount.Load() != 3 {
		t.Fatalf("expected negative cache hit at 14s, upstream count = %d", upCount.Load())
	}
	clock.add(2 * time.Second)
	_ = exchangeUDPClient(t, s.Addr(), nxPkt)
	if upCount.Load() != 4 {
		t.Fatalf("expected negative cache expiry at 16s, upstream count = %d", upCount.Load())
	}

	// Cache entry and byte bounds.
	s.Flush()
	oldTbl := s.table.Load()
	oldGen := s.cache.generation()
	s.Set(&Config{BaseDomain: "zedhub.internal", NetworkName: "team"})
	now = clock.now()
	s.cache.put(oldGen, oldTbl, s.table.Load, cacheKey{name: "stale.example", qType: dnsmessage.TypeA, qClass: dnsmessage.ClassINET, rd: true}, make([]byte, 32), 30, now)
	s.cache.mu.Lock()
	entriesAfterStale := len(s.cache.entries)
	s.cache.mu.Unlock()
	if entriesAfterStale != 0 {
		t.Fatalf("answer from old table entered new cache")
	}

	curTbl := s.table.Load()
	curGen := s.cache.generation()
	for i := range cacheMaxEntries + 50 {
		key := cacheKey{name: fmt.Sprintf("h%d.example", i), qType: dnsmessage.TypeA, qClass: dnsmessage.ClassINET}
		s.cache.put(curGen, curTbl, s.table.Load, key, make([]byte, 32), 30, now)
	}
	s.cache.mu.Lock()
	gotEntries := len(s.cache.entries)
	s.cache.mu.Unlock()
	if gotEntries > cacheMaxEntries {
		t.Fatalf("cache entries = %d, exceeds %d", gotEntries, cacheMaxEntries)
	}
	big := make([]byte, 4096)
	for i := range 300 {
		key := cacheKey{name: fmt.Sprintf("b%d.example", i), qType: dnsmessage.TypeA, qClass: dnsmessage.ClassINET}
		s.cache.put(curGen, curTbl, s.table.Load, key, big, 30, now)
	}
	s.cache.mu.Lock()
	gotBytes := s.cache.bytes
	s.cache.mu.Unlock()
	if gotBytes > cacheMaxBytes {
		t.Fatalf("cache bytes = %d, exceeds %d", gotBytes, cacheMaxBytes)
	}
}

func TestDNSUpstreamAnswerMustMatch(t *testing.T) {
	qName := dnsmessage.MustNewName("Test.Example.")
	q := dnsmessage.Question{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}

	buildResp := func(id uint16, resp bool, name string, qt dnsmessage.Type, qc dnsmessage.Class) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: resp, RCode: dnsmessage.RCodeSuccess})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qt, Class: qc})
		out, _ := b.Finish()
		return out
	}

	cases := []struct {
		name    string
		raw     []byte
		wantErr bool
	}{
		{"matching case-insensitive", buildResp(0x1234, true, "test.example.", dnsmessage.TypeA, dnsmessage.ClassINET), false},
		{"wrong id", buildResp(0x1235, true, "test.example.", dnsmessage.TypeA, dnsmessage.ClassINET), true},
		{"not response", buildResp(0x1234, false, "test.example.", dnsmessage.TypeA, dnsmessage.ClassINET), true},
		{"wrong name", buildResp(0x1234, true, "other.example.", dnsmessage.TypeA, dnsmessage.ClassINET), true},
		{"wrong type", buildResp(0x1234, true, "test.example.", dnsmessage.TypeAAAA, dnsmessage.ClassINET), true},
		{"wrong class", buildResp(0x1234, true, "test.example.", dnsmessage.TypeA, dnsmessage.ClassCHAOS), true},
		{"oversized", make([]byte, maxUpstreamReadBytes+1), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateUpstreamAnswer(tc.raw, 0x1234, q)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestDNSTruncatedAnswerUsesTCP(t *testing.T) {
	tcpLn, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	upAddr := tcpLn.Addr().(*net.TCPAddr).AddrPort()
	udpConn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(upAddr))
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("udp listen: %v", err)
	}

	var tcpHits atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, src, err := udpConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) != 1 {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:               req.ID,
				Response:         true,
				Truncated:        true,
				RecursionDesired: req.RecursionDesired,
			})
			_ = b.StartQuestions()
			_ = b.Question(req.Questions[0])
			if out, err := b.Finish(); err == nil {
				_, _ = udpConn.WriteToUDPAddrPort(out, src)
			}
		}
	}()
	tcpDone := make(chan struct{})
	go func() {
		defer close(tcpDone)
		for {
			c, err := tcpLn.AcceptTCP()
			if err != nil {
				return
			}
			tcpHits.Add(1)
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err == nil {
				pkt := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(c, pkt); err == nil {
					if resp := replyWithA(pkt, [4]byte{198, 51, 100, 99}, 30); resp != nil {
						binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
						_, _ = c.Write(lenBuf[:])
						_, _ = c.Write(resp)
					}
				}
			}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		<-done
		<-tcpDone
	})

	s := mustStartServer(t, Options{
		Previous: func() []netip.AddrPort { return []netip.AddrPort{upAddr} },
	})
	msg := unpackMsg(t, exchangeUDPClient(t, s.Addr(), buildTestQuery(t, 42, "tc.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)))
	if msg.Truncated {
		t.Fatalf("expected full answer after TCP retry")
	}
	if len(msg.Answers) != 1 || msg.Answers[0].Body.(*dnsmessage.AResource).A != ([4]byte{198, 51, 100, 99}) {
		t.Fatalf("unexpected TCP retry answer: %+v", msg.Answers)
	}
	if tcpHits.Load() != 1 {
		t.Fatalf("tcp hits = %d, want 1", tcpHits.Load())
	}
}

func TestDNSCloseStopsGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	s, err := New(Options{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Hosts:       []Host{{Name: "a", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}}},
	})
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	q := buildTestQuery(t, 1, "a.team.zedhub.internal.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)
	_ = exchangeUDPClient(t, s.Addr(), q)
	_ = exchangeTCPClient(t, s.Addr(), q)

	if err := s.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	deadline := time.Now().Add(250 * time.Millisecond)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}

func FuzzHandleQuery(f *testing.F) {
	f.Add(buildTestQuery(f, 1, "web.team.zedhub.internal.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0))
	f.Add(buildTestQuery(f, 2, "web.team.zedhub.internal.", dnsmessage.TypeAAAA, dnsmessage.ClassINET, true, 1232))
	f.Add(buildTestQuery(f, 3, "2.0.64.100.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.ClassINET, false, 0))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1})
	f.Add([]byte{})

	s, err := New(Options{Listen: netip.MustParseAddrPort("127.0.0.1:0")})
	if err != nil {
		f.Fatalf("New: %v", err)
	}
	s.Set(&Config{
		BaseDomain:  "zedhub.internal",
		NetworkName: "team",
		Overlay:     []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		Hosts:       []Host{{Name: "web", Addrs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}}},
	})

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, isUDP := range []bool{true, false} {
			resp, ok := s.handleQuery(context.Background(), data, isUDP)
			if !ok {
				continue
			}
			limit := maxTCPMessageBytes
			if isUDP {
				limit = maxEDNSUDPBytes
			}
			if len(resp) > limit {
				t.Fatalf("response too large: %d > %d (isUDP=%v)", len(resp), limit, isUDP)
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(resp); err != nil {
				t.Fatalf("produced invalid response: %v", err)
			}
		}
	})
}

func FuzzUpstreamAnswer(f *testing.F) {
	q := dnsmessage.Question{
		Name:  dnsmessage.MustNewName("test.example."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	req := buildTestQuery(f, 0x1234, "test.example.", dnsmessage.TypeA, dnsmessage.ClassINET, true, 0)
	f.Add(replyWithA(req, [4]byte{198, 51, 100, 1}, 30))
	f.Add(replyWithNXDOMAIN(req, 15))
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1})

	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := validateUpstreamAnswer(data, 0x1234, q)
		if err != nil {
			return
		}
		if !msg.Response || msg.ID != 0x1234 || msg.OpCode != 0 {
			t.Fatalf("accepted mismatched header: %+v", msg.Header)
		}
		if len(msg.Questions) != 1 || msg.Questions[0].Type != q.Type || msg.Questions[0].Class != q.Class || !equalNameCI(msg.Questions[0].Name, q.Name) {
			t.Fatalf("accepted mismatched question: %+v", msg.Questions)
		}
	})
}

// Two networks with the same host name: each side answers its own node and
// treats the other network like a missing name, forward and reverse.
func TestAB12_DNSTwoNetworksStayApart(t *testing.T) {
	type side struct {
		server       *Server
		network, ptr string
		addr         netip.Addr
	}
	var sides []side
	for _, n := range []struct{ network, prefix, addr, ptr string }{
		{"red", "100.64.0.0/16", "100.64.0.2", "2.0.64.100.in-addr.arpa."},
		{"blue", "100.65.0.0/16", "100.65.0.2", "2.0.65.100.in-addr.arpa."},
	} {
		s, addr := mustStartServer(t, Options{}), netip.MustParseAddr(n.addr)
		s.Set(&Config{BaseDomain: "zedhub.internal", NetworkName: n.network, Overlay: []netip.Prefix{netip.MustParsePrefix(n.prefix)},
			Hosts: []Host{{Name: "web", Addrs: []netip.Addr{addr}}}})
		sides = append(sides, side{s, n.network, n.ptr, addr})
	}
	ask := func(s side, name string, kind dnsmessage.Type) []byte {
		return exchangeUDPClient(t, s.server.Addr(), buildTestQuery(t, 1, name, kind, dnsmessage.ClassINET, true, 0))
	}
	for i, own := range sides {
		other := sides[1-i]
		got := unpackMsg(t, ask(own, "web."+own.network+".zedhub.internal.", dnsmessage.TypeA))
		if len(got.Answers) != 1 {
			t.Fatalf("%s: %d answers for the own node", own.network, len(got.Answers))
		}
		if a, ok := got.Answers[0].Body.(*dnsmessage.AResource); !ok || netip.AddrFrom4(a.A) != own.addr {
			t.Fatalf("%s: own node answers %v", own.network, got.Answers[0].Body)
		}
		foreign := ask(own, "web."+other.network+".zedhub.internal.", dnsmessage.TypeA)
		missing := ask(own, "web.none.zedhub.internal.", dnsmessage.TypeA)
		if unpackMsg(t, foreign).RCode != dnsmessage.RCodeNameError || !bytes.Equal(stripIDAndQuestion(t, foreign), stripIDAndQuestion(t, missing)) {
			t.Errorf("%s: the name of the other network differs from a missing one", own.network)
		}
		if ptr := unpackMsg(t, ask(own, other.ptr, dnsmessage.TypePTR)); len(ptr.Answers) != 0 {
			t.Errorf("%s: the address of the other network has a name", own.network)
		}
	}
}
