package abuse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
	"github.com/zed378/zedhub/internal/agent/portmap"
)

// portmapRouter is a router that answers every request in the same way.
type portmapRouter struct {
	answer func(context.Context) (portmap.Mapping, error)
	mu     sync.Mutex
	asked  []portmap.Request
}

func (*portmapRouter) Protocol() portmap.Protocol { return portmap.ProtocolPCP }
func (p *portmapRouter) Map(ctx context.Context, r portmap.Request) (portmap.Mapping, error) {
	p.mu.Lock()
	p.asked = append(p.asked, r)
	p.mu.Unlock()
	return p.answer(ctx)
}
func (*portmapRouter) Unmap(context.Context, portmap.Request) error { return nil }

// portmapRun connects a mapping service to a real candidate inventory that
// already holds a STUN and a local address, and runs it for d.
func portmapRun(t *testing.T, router *portmapRouter, d time.Duration, check func([]netip.AddrPort)) {
	t.Helper()
	inv := candidate.New(nil)
	inv.SetLocal([]netip.Addr{netip.MustParseAddr("192.168.1.20")}, 51820)
	s := portmap.New(portmap.Config{
		Clients: []portmap.Client{router},
		Gateway: func() (portmap.Gateway, bool) {
			return portmap.Gateway{Addr: netip.MustParseAddr("192.168.1.1"), Source: netip.MustParseAddr("192.168.1.20")}, true
		},
		Port:     func() uint16 { return 51820 },
		Overlay:  func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("7.7.0.0/16")} },
		OnMapped: inv.SetMapped,
		OnEvent:  func(portmap.Protocol, portmap.Reason) {},
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(time.Minute) {
		inv.ObserveReflexive(netip.MustParseAddrPort("8.8.4.4:41000"), netip.MustParseAddrPort("9.9.9.9:3478"))
		synctest.Wait()
		var got []netip.AddrPort
		for _, c := range inv.Snapshot().Candidates {
			got = append(got, c.AddrPort)
		}
		check(got)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
}

// A router cannot make peers probe hosts inside their own networks, and it can
// add at most one address.
func TestAB07_RouterCannotInjectForbiddenCandidates(t *testing.T) {
	for _, ext := range []string{"127.0.0.1:22", "10.0.0.1:22", "172.16.9.9:53", "192.168.1.1:80", "100.64.0.9:51820", "169.254.169.254:80", "224.0.0.1:1900", "255.255.255.255:9", "0.0.0.0:1", "7.7.0.1:51820", "[fd00::1]:1", "8.8.8.8:0"} {
		synctest.Test(t, func(t *testing.T) {
			router := &portmapRouter{answer: func(context.Context) (portmap.Mapping, error) {
				return portmap.Mapping{External: netip.MustParseAddrPort(ext), Lease: time.Hour}, nil
			}}
			portmapRun(t, router, 2*time.Hour, func(got []netip.AddrPort) {
				if len(got) != 2 || got[0].String() != "8.8.4.4:41000" || got[1].String() != "192.168.1.20:51820" {
					t.Fatalf("a grant of %s changed the candidates", ext)
				}
			})
		})
	}
	synctest.Test(t, func(t *testing.T) {
		n := 0
		router := &portmapRouter{answer: func(context.Context) (portmap.Mapping, error) {
			n++
			return portmap.Mapping{External: netip.AddrPortFrom(netip.MustParseAddr("8.8.8.8"), uint16(1000+n)), Lease: portmap.MinLease}, nil
		}}
		portmapRun(t, router, time.Hour, func(got []netip.AddrPort) {
			if len(got) != 3 {
				t.Fatalf("%d candidates, want one mapped address beside the others", len(got))
			}
		})
		if n > 61 {
			t.Fatalf("%d requests in one hour", n)
		}
	})
}

// AB-10: without a mapping the other candidates stay as they are, and the agent
// asks only for its own port.
func TestAB10_FailedMappingLeavesOtherCandidates(t *testing.T) {
	for name, answer := range map[string]func(context.Context) (portmap.Mapping, error){
		"refused":     func(context.Context) (portmap.Mapping, error) { return portmap.Mapping{}, portmap.ErrRefused },
		"not offered": func(context.Context) (portmap.Mapping, error) { return portmap.Mapping{}, portmap.ErrNotOffered },
		"hangs":       func(ctx context.Context) (portmap.Mapping, error) { <-ctx.Done(); return portmap.Mapping{}, ctx.Err() },
	} {
		synctest.Test(t, func(t *testing.T) {
			router := &portmapRouter{answer: answer}
			portmapRun(t, router, 3*time.Hour, func(got []netip.AddrPort) {
				if len(got) != 2 {
					t.Fatalf("%s: %d candidates, want 2", name, len(got))
				}
			})
			for _, r := range router.asked {
				if r.Port != 51820 || r.Source.String() != "192.168.1.20" || r.Gateway.String() != "192.168.1.1" {
					t.Fatalf("%s: a request names another service", name)
				}
			}
			if n := len(router.asked); n == 0 || n > 12 {
				t.Fatalf("%s: %d requests in three hours", name, n)
			}
		})
	}
}

// AB-07: a UPnP answer cannot send the agent to another host or port, and an
// endless body ends. The victim is another service on the router's address.
func TestAB07_UPnPStaysOnTheRouter(t *testing.T) {
	loop := netip.MustParseAddr("127.0.0.1")
	listen := func(h http.HandlerFunc) uint16 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(func() { _ = srv.Close() })
		return l.Addr().(*net.TCPAddr).AddrPort().Port()
	}
	var mu sync.Mutex
	victims := 0
	victim := listen(func(http.ResponseWriter, *http.Request) { mu.Lock(); victims++; mu.Unlock() })
	device := func(control string) string {
		return `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>` + control + `</controlURL></service></serviceList></device></root>`
	}
	router := listen(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/", victim), http.StatusFound)
		case "/other-port":
			_, _ = io.WriteString(w, device(fmt.Sprintf("http://127.0.0.1:%d/ctl", victim)))
		case "/other-host":
			_, _ = io.WriteString(w, device("http://127.0.0.2:80/ctl"))
		case "/entity":
			_, _ = io.WriteString(w, `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>`+device("/ctl"))
		case "/endless":
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, strings.Repeat("<a>", 1000)); err != nil {
					return
				}
			}
		default:
			t.Errorf("unexpected request")
		}
	})
	for _, location := range []string{
		fmt.Sprintf("http://127.0.0.1:%d/redirect", router), fmt.Sprintf("http://127.0.0.1:%d/other-port", router),
		fmt.Sprintf("http://127.0.0.1:%d/other-host", router), fmt.Sprintf("http://127.0.0.1:%d/entity", router),
		fmt.Sprintf("http://127.0.0.1:%d/endless", router), fmt.Sprintf("http://localhost:%d/", victim),
		fmt.Sprintf("http://127.0.0.2:%d/", victim), fmt.Sprintf("http://user@127.0.0.1:%d/", victim),
	} {
		t.Run(location[strings.LastIndex(location, "/")+1:], func(t *testing.T) {
			t.Parallel()
			ssdp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				buf := make([]byte, 2048)
				for {
					_, from, err := ssdp.ReadFromUDPAddrPort(buf)
					if err != nil {
						return
					}
					_, _ = ssdp.WriteToUDPAddrPort([]byte("HTTP/1.1 200 OK\r\nLOCATION: "+location+"\r\n\r\n"), from)
				}
			}()
			defer func() { _ = ssdp.Close(); <-done }()
			c := portmap.NewUPnP(ssdp.LocalAddr().(*net.UDPAddr).AddrPort())
			_, err = c.Map(t.Context(), portmap.Request{Gateway: loop, Source: loop, Port: 51820})
			if !errors.Is(err, portmap.ErrNotOffered) {
				t.Errorf("err = %v, want ErrNotOffered", err)
			}
			if err != nil && (strings.Contains(err.Error(), "127.0") || strings.Contains(err.Error(), "localhost")) {
				t.Error("the error holds an address (AB-21)")
			}
		})
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		if victims != 0 {
			t.Errorf("the agent sent %d requests to another service", victims)
		}
	})
}
