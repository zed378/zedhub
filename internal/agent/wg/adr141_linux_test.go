//go:build linux

package wg

import (
	"net"
	"testing"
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
	if m.admitUAPI(a) {
		t.Fatal("ninth connection accepted")
	}
	if len(m.uapiConns) != 8 {
		t.Fatal("refused connection retained")
	}
	for c := range m.uapiConns {
		delete(m.uapiConns, c)
		break
	}
	if !m.admitUAPI(a) {
		t.Fatal("released slot not reusable")
	}
}
