package wg

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// ADR-141: eight live clients must keep working while the ninth is refused;
// rejection must leave the accept loop available and shutdown must join it.
func TestUAPIConcurrentConnectionLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	var workers sync.WaitGroup
	workers.Add(1)
	go serveUAPI(ln, func(c net.Conn) { _, _ = io.Copy(c, c) }, 10*time.Second, &mu, conns, &workers)
	var clients []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		for _, c := range clients {
			_ = c.Close()
		}
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		select {
		case <-done:
			mu.Lock()
			defer mu.Unlock()
			if len(conns) != 0 {
				t.Error("joined UAPI workers retained connections")
			}
		case <-time.After(5 * time.Second):
			t.Error("UAPI workers did not join after listener and clients closed")
		}
	})
	dial := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	echo := func(c net.Conn) {
		t.Helper()
		if _, err := c.Write([]byte{42}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 42 {
			t.Fatalf("admitted client lost exchange: byte=%d error=%v", b[0], err)
		}
	}
	for range 8 {
		echo(dial())
	}
	for range 2 {
		c := dial()
		var b [1]byte
		if _, err := c.Read(b[:]); err != io.EOF {
			t.Fatalf("excess connection not closed immediately: %v", err)
		}
	}
	for _, c := range clients[:8] {
		echo(c)
	}
	_ = clients[0].Close()
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		mu.Lock()
		n := len(conns)
		mu.Unlock()
		if n == 7 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("completed exchange did not release its admission slot")
		case <-tick.C:
		}
	}
	echo(dial())
}

type uapiDeadlineFailure struct{ net.Conn }

func (uapiDeadlineFailure) SetDeadline(time.Time) error { return net.ErrClosed }

type uapiDeadlineFailureListener struct {
	net.Listener
	remaining int
}

func (ln *uapiDeadlineFailureListener) Accept() (net.Conn, error) {
	c, err := ln.Listener.Accept()
	if err == nil && ln.remaining > 0 {
		ln.remaining--
		return uapiDeadlineFailure{c}, nil
	}
	return c, err
}

// ADR-141 / P1-09: a failed deadline must close the connection without
// invoking the handler or consuming an admission slot for later clients.
func TestUAPIDeadlineFailureReleasesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	var workers sync.WaitGroup
	workers.Add(1)
	called := make(chan struct{}, 10)
	go serveUAPI(&uapiDeadlineFailureListener{ln, 9}, func(c net.Conn) {
		called <- struct{}{}
		_, _ = c.Write([]byte{42})
	}, time.Second, &mu, conns, &workers)
	t.Cleanup(func() {
		_ = ln.Close()
		workers.Wait()
	})
	for i := range 10 {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		var b [1]byte
		n, err := c.Read(b[:])
		_ = c.Close()
		if i < 9 && (n != 0 || err != io.EOF) {
			t.Fatalf("deadline failure did not close client: bytes=%d error=%v", n, err)
		}
		if i == 9 && (n != 1 || err != nil || b[0] != 42) {
			t.Fatalf("deadline failures blocked later client: bytes=%d error=%v", n, err)
		}
	}
	if len(called) != 1 {
		t.Fatalf("handler ran %d times; want only the valid-deadline connection", len(called))
	}
}
