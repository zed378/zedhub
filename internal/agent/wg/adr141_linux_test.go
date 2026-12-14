//go:build linux

package wg

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestAB20ADR141UAPIConnectionLimit(t *testing.T) {
	m := &Manager{uapiConns: make(map[net.Conn]struct{})}
	for i := 0; i < 8; i++ {
		a, b := net.Pipe()
		defer func() { _ = a.Close() }()
		defer func() { _ = b.Close() }()
		if !m.admitUAPI(a) {
			t.Fatal("boundary connection refused")
		}
	}
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	if err := b.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if m.admitUAPI(a) {
		t.Fatal("ninth connection accepted")
	}
	var buf [1]byte
	if n, err := b.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatalf("refused peer read = (%d, %v), want (0, EOF)", n, err)
	}
	if len(m.uapiConns) != 8 {
		t.Fatal("refused connection retained")
	}
	for c := range m.uapiConns {
		delete(m.uapiConns, c)
		break
	}
	fresh, peer := net.Pipe()
	defer func() { _ = fresh.Close() }()
	defer func() { _ = peer.Close() }()
	if !m.admitUAPI(fresh) {
		t.Fatal("released slot not reusable")
	}
}
