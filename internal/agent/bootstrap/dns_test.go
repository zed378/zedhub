package bootstrap

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/dns"
	"github.com/zed378/zedhub/internal/agent/hostdns"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"golang.org/x/net/dns/dnsmessage"
)

type fakeHostDNS struct {
	mu                          sync.Mutex
	applyErr, restoreErr, fresh error
	configs                     []hostdns.Config
	restores                    int
	listening                   func() bool
	restoredWhileServing        bool
}

func (h *fakeHostDNS) Apply(_ context.Context, c hostdns.Config) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.configs = append(h.configs, c)
	return h.applyErr
}

func (h *fakeHostDNS) Restore(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restores++
	h.restoredWhileServing = h.listening != nil && h.listening()
	return h.restoreErr
}

func (h *fakeHostDNS) Previous() []netip.AddrPort { return nil }

func (h *fakeHostDNS) Upstreams() []netip.AddrPort { return nil }

func (h *fakeHostDNS) Refresh() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.fresh
}

type dnsEventLog struct {
	mu   sync.Mutex
	seen []string
}

func (e *dnsEventLog) DNS(reason string, _ bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen = append(e.seen, reason)
}

func (e *dnsEventLog) reasons() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.seen)
}

func freeLoopback(t *testing.T) netip.AddrPort {
	t.Helper()
	// Windows gives TCP ports in order and reserves whole ranges for UDP.
	for range 500 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().(*net.TCPAddr).AddrPort()
		_ = l.Close()
		if u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr)); err == nil {
			_ = u.Close()
			return addr
		}
	}
	t.Fatal("no free port")
	return netip.AddrPort{}
}

func testDNSService(t *testing.T, host *fakeHostDNS) (*dnsService, *dnsEventLog) {
	t.Helper()
	events := &dnsEventLog{}
	s := &dnsService{host: host, listen: freeLoopback(t), ifname: func() string { return "zedhub0" }, events: events, check: time.Hour, wake: make(chan struct{}, 1)}
	host.listening = func() bool { _, ok := lookupA(s.listen, "db.team.zedhub.internal."); return ok }
	t.Cleanup(s.closeServer)
	return s, events
}

func dnsView() *controlv1.NetmapSnapshot {
	return &controlv1.NetmapSnapshot{
		Self: &controlv1.SelfNode{NodeName: "me", Addresses: []string{"100.64.0.1/32"}},
		Peers: []*controlv1.PeerView{
			{NodeName: "db", AllowedIps: []string{"100.64.0.2/32", "fd00::2/128", "10.9.0.0/16"}},
			{NodeName: "", AllowedIps: []string{"100.64.0.3/32"}},
		},
		DnsConfig: &controlv1.DnsConfig{
			BaseDomain: "zedhub.internal", NetworkName: "team", OverlayPrefixes: []string{"100.64.0.0/10", "fd00:1234::/48"},
			SplitRoutes: []*controlv1.SplitDnsRoute{{Domain: "corp.example", Servers: []string{"192.0.2.53:53"}}},
		},
	}
}

// lookupA returns the answer code, and whether the resolver answered at all.
func lookupA(server netip.AddrPort, name string) (dnsmessage.Message, bool) {
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, err := query.Pack()
	if err != nil {
		return dnsmessage.Message{}, false
	}
	conn, err := net.Dial("udp", server.String())
	if err != nil {
		return dnsmessage.Message{}, false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(raw); err != nil {
		return dnsmessage.Message{}, false
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	var answer dnsmessage.Message
	if err != nil || answer.Unpack(buf[:n]) != nil {
		return dnsmessage.Message{}, false
	}
	return answer, true
}

func wantState(t *testing.T, s *dnsService, want string) {
	t.Helper()
	if got, _ := s.status(); got != want {
		t.Fatalf("state %q, want %q", got, want)
	}
}

func TestDNSFollowsTheInstalledView(t *testing.T) {
	host := &fakeHostDNS{}
	s, events := testDNSService(t, host)
	s.reconcile(t.Context())
	wantState(t, s, dnsDisabled)
	if host.restores != 0 || len(host.configs) != 0 || len(events.reasons()) != 0 {
		t.Fatal("DNS that is off touched the host")
	}

	s.setView(dnsView())
	s.reconcile(t.Context())
	wantState(t, s, dnsActive)
	want := []string{"zedhub.internal", "corp.example", "100.in-addr.arpa", "4.3.2.1.0.0.d.f.ip6.arpa"}
	if len(host.configs) != 1 || !slices.Equal(host.configs[0].Domains[:3], want[:3]) || host.configs[0].Listen != s.listen || host.configs[0].Interface != "zedhub0" {
		t.Fatalf("host setup %+v", host.configs)
	}
	if got := host.configs[0].Domains[3]; got != "0.0.0.0."+want[3] {
		t.Fatalf("IPv6 reverse zone %q", got)
	}
	answer, ok := lookupA(s.listen, "db.team.zedhub.internal.")
	if !ok || len(answer.Answers) != 1 || answer.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{100, 64, 0, 2} {
		t.Fatalf("answer %+v", answer)
	}

	off := dnsView()
	off.DnsConfig = nil
	s.setView(off)
	s.reconcile(t.Context())
	wantState(t, s, dnsDisabled)
	if host.restores != 1 || !host.restoredWhileServing {
		t.Fatalf("%d restores; the resolver must still run during the restore: %v", host.restores, host.restoredWhileServing)
	}
	if _, ok := lookupA(s.listen, "db.team.zedhub.internal."); ok {
		t.Fatal("the resolver still answers")
	}
	if got := events.reasons(); !slices.Equal(got, []string{"active", "disabled"}) {
		t.Fatalf("events %v", got)
	}
}

// AB-13: an expired lease takes the names away, but internal queries still end
// at the agent and do not go to another resolver.
func TestAB13_DNSNamesEndWithTheLease(t *testing.T) {
	s, _ := testDNSService(t, &fakeHostDNS{})
	s.setView(dnsView())
	s.reconcile(t.Context())
	s.clearNames()
	wantState(t, s, dnsExpired)
	answer, ok := lookupA(s.listen, "db.team.zedhub.internal.")
	if !ok || answer.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("answer after expiry %+v, %v", answer, ok)
	}
	s.setView(dnsView())
	wantState(t, s, dnsActive)
	if answer, ok = lookupA(s.listen, "db.team.zedhub.internal."); !ok || len(answer.Answers) != 1 {
		t.Fatal("a new view did not bring the names back")
	}
}

func TestDNSHostFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		host     *fakeHostDNS
		restores int
		event    string
	}{
		"unsupported": {&fakeHostDNS{applyErr: hostdns.ErrUnavailable}, 0, "unavailable"},
		// The host may be half changed, so the end must restore it.
		"command failed": {&fakeHostDNS{applyErr: errors.New("x")}, 1, "host_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			s, events := testDNSService(t, tc.host)
			s.setView(dnsView())
			s.reconcile(t.Context())
			s.reconcile(t.Context())
			wantState(t, s, dnsUnavailable)
			if got := events.reasons(); !slices.Equal(got, []string{tc.event}) {
				t.Fatalf("events %v", got)
			}
			s.stop(t.Context())
			if tc.host.restores != tc.restores {
				t.Fatalf("%d restores, want %d", tc.host.restores, tc.restores)
			}
		})
	}
}

// AB-17: another program that took over resolv.conf keeps it.
func TestAB17_DNSLeavesAnExternalChangeAlone(t *testing.T) {
	host := &fakeHostDNS{}
	s, events := testDNSService(t, host)
	s.setView(dnsView())
	s.reconcile(t.Context())
	host.fresh = hostdns.ErrModified
	s.networkChanged()
	s.reconcile(t.Context())
	s.reconcile(t.Context())
	wantState(t, s, dnsUnavailable)
	if len(host.configs) != 1 || !slices.Equal(events.reasons(), []string{"active", "modified_externally"}) {
		t.Fatalf("%d applies, events %v", len(host.configs), events.reasons())
	}
}

func TestDNSRunRestoresOnStop(t *testing.T) {
	host := &fakeHostDNS{}
	s, _ := testDNSService(t, host)
	s.setView(dnsView())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if state, _ := s.status(); state == dnsActive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("DNS did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if host.restores != 1 || !host.restoredWhileServing {
		t.Fatalf("restores %d, while serving %v", host.restores, host.restoredWhileServing)
	}
	if state, base := s.status(); state != "" || base != "" {
		t.Fatalf("state after stop %q %q", state, base)
	}
}

func TestDNSRestoreFailureKeepsTheResolver(t *testing.T) {
	host := &fakeHostDNS{}
	s, _ := testDNSService(t, host)
	s.setView(dnsView())
	s.reconcile(t.Context())
	host.restoreErr = errors.New("x")
	off := dnsView()
	off.DnsConfig = nil
	s.setView(off)
	s.reconcile(t.Context())
	wantState(t, s, dnsUnavailable)
	if _, ok := lookupA(s.listen, "db.team.zedhub.internal."); !ok {
		t.Fatal("the host still asks the agent, which no longer answers")
	}
	host.restoreErr = nil
	s.reconcile(t.Context())
	wantState(t, s, dnsDisabled)
}

func TestReverseZone(t *testing.T) {
	for prefix, want := range map[string]string{
		"10.1.2.0/24": "2.1.10.in-addr.arpa", "100.64.0.0/10": "100.in-addr.arpa", "10.0.0.0/8": "10.in-addr.arpa",
		"fd12:3456::/32": "6.5.4.3.2.1.d.f.ip6.arpa", "fd12::/18": "2.1.d.f.ip6.arpa",
	} {
		if got := reverseZone(netip.MustParsePrefix(prefix)); got != want {
			t.Errorf("reverseZone(%s) = %q, want %q", prefix, got, want)
		}
	}
	if d := routingDomains(&dns.Config{BaseDomain: "zedhub.internal"}, false); !slices.Equal(d, []string{"zedhub.internal"}) {
		t.Errorf("domains %v", d)
	}
}
