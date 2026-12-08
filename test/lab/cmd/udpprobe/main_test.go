package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func socket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
func startEcho(t *testing.T, c *net.UDPConn) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, c) }()
	t.Cleanup(func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(time.Second):
			t.Error("shutdown timed out")
		}
	})
}
func TestFixedSocket(t *testing.T) {
	a, b, c := socket(t), socket(t), socket(t)
	startEcho(t, a)
	startEcho(t, b)
	var out bytes.Buffer
	e := probe(context.Background(), c, []*net.UDPAddr{a.LocalAddr().(*net.UDPAddr), b.LocalAddr().(*net.UDPAddr)}, config{timeout: time.Second, tag: "calibration", expect: "reply", count: 2}, &out)
	if e != nil {
		t.Fatal(e)
	}
	d := json.NewDecoder(&out)
	for i := 0; i < 4; i++ {
		var r observation
		if e := d.Decode(&r); e != nil {
			t.Fatal(e)
		}
		if r.Observed != c.LocalAddr().String() || r.Result != "reply" {
			t.Fatalf("%+v", r)
		}
	}
}
func TestDrop(t *testing.T) {
	s, c := socket(t), socket(t)
	cfg := config{timeout: 30 * time.Millisecond, tag: "blocked", expect: "drop", count: 1}
	var out bytes.Buffer
	if e := probe(context.Background(), c, []*net.UDPAddr{s.LocalAddr().(*net.UDPAddr)}, cfg, &out); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(out.String(), `"result":"drop"`) {
		t.Fatal("missing evidence")
	}
	startEcho(t, s)
	cfg.timeout = time.Second
	if e := probe(context.Background(), c, []*net.UDPAddr{s.LocalAddr().(*net.UDPAddr)}, cfg, &out); e == nil {
		t.Fatal("unexpected reply accepted")
	}
}
func TestTimeoutAndCancellation(t *testing.T) {
	s, c := socket(t), socket(t)
	targets := []*net.UDPAddr{s.LocalAddr().(*net.UDPAddr)}
	cfg := config{timeout: 20 * time.Millisecond, tag: "test", expect: "reply", count: 1}
	if e := probe(context.Background(), c, targets, cfg, &bytes.Buffer{}); e == nil {
		t.Fatal("missing reply accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg.expect = "drop"
	if e := probe(ctx, c, targets, cfg, &bytes.Buffer{}); e == nil {
		t.Fatal("cancel accepted as drop")
	}
}
func TestDecode(t *testing.T) {
	valid := `{"kind":"probe","tag":"fixed-1","seq":1}`
	if _, e := decode([]byte(valid)); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"", `{}`, valid + `{}`, `{"kind":"probe","tag":"bad tag"}`, `{"kind":"echo","tag":"x","observed":"bad"}`, strings.Repeat("x", maxPacket+1)} {
		if _, e := decode([]byte(s)); e == nil {
			t.Errorf("accepted length %d", len(s))
		}
	}
}
func TestCLIInvalid(t *testing.T) {
	for _, a := range [][]string{{"-mode=no"}, {"-mode=probe"}, {"-mode=probe", "-targets=localhost:9"}, {"-mode=probe", "-targets=127.0.0.1:9", "-expect=no"}, {"-count=0"}, {"-timeout=0s"}, {"-tag=bad tag"}, {"extra"}} {
		if e := run(context.Background(), a, &bytes.Buffer{}, &bytes.Buffer{}); e == nil {
			t.Errorf("accepted %v", a)
		}
	}
}
func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"kind":"probe","tag":"synthetic","seq":1}`))
	f.Add([]byte(`{"kind":"echo","tag":"synthetic","seq":1,"observed":"127.0.0.1:9000"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, e := decode(b)
		if e != nil {
			return
		}
		if len(b) > maxPacket || !validTag(p.Tag) {
			t.Fatal("invalid packet accepted")
		}
		encoded, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip, err := decode(encoded)
		if err != nil || roundTrip != p {
			t.Fatalf("accepted packet did not round trip: %#v, %v", roundTrip, err)
		}
	})
}

func FuzzEndpoint(f *testing.F) {
	f.Add("127.0.0.1:1234", false)
	f.Add("0.0.0.0:0", true)
	f.Add("[::1]:1234", false)
	f.Fuzz(func(t *testing.T, raw string, local bool) {
		addr, err := endpoint(raw, local)
		if err != nil {
			return
		}
		got := addr.AddrPort()
		if !got.Addr().Is4() || got.Addr().IsMulticast() || got.Addr() == netip.MustParseAddr("255.255.255.255") {
			t.Fatalf("accepted non-unicast IPv4 endpoint: %v", got)
		}
		if !local && (got.Port() == 0 || got.Addr().IsUnspecified()) {
			t.Fatalf("accepted non-local invalid target: %v", got)
		}
	})
}

func TestEchoDiscardsInvalidPackets(t *testing.T) {
	for name, payload := range map[string][]byte{
		"malformed": []byte("invalid"),
		"oversized": bytes.Repeat([]byte("x"), maxPacket+1),
		"non_probe": []byte(`{"kind":"echo","tag":"synthetic","seq":1,"observed":"127.0.0.1:9000"}`),
	} {
		t.Run(name, func(t *testing.T) {
			server, client := socket(t), socket(t)
			startEcho(t, server)
			target := server.LocalAddr().(*net.UDPAddr)
			if err := client.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := client.WriteToUDP(payload, target); err != nil {
				t.Fatal(err)
			}
			// P0-07/AB-04: receive filters malformed or mismatched replies, so only
			// a raw read can establish that the echo server sent no datagram.
			if err := client.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			var buf [maxPacket + 1]byte
			n, _, err := client.ReadFromUDP(buf[:])
			if err == nil {
				t.Fatalf("rejected packet produced a %d-byte datagram", n)
			}
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				t.Fatalf("absence check failed without a read timeout: %v", err)
			}
			if err := probe(context.Background(), client, []*net.UDPAddr{target}, config{timeout: time.Second, tag: "valid", expect: "reply", count: 1}, &bytes.Buffer{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestProbeCancellationWhileWaiting(t *testing.T) {
	server, client := socket(t), socket(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := probe(ctx, client, []*net.UDPAddr{server.LocalAddr().(*net.UDPAddr)}, config{timeout: time.Second, tag: "cancel", expect: "drop", count: 1}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("context timeout accepted as network drop")
	}
}
func TestSocketFailureIsNotDrop(t *testing.T) {
	server, client := socket(t), socket(t)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := probe(context.Background(), client, []*net.UDPAddr{server.LocalAddr().(*net.UDPAddr)}, config{timeout: time.Second, tag: "closed", expect: "drop", count: 1}, &bytes.Buffer{}); err == nil {
		t.Fatal("closed socket accepted as drop")
	}
}
