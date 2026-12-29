package pktfilter

import (
	"errors"
	"slices"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

type fakeTUN struct {
	tun.Device
	read    [][]byte
	written [][]byte
	err     error
}

func (d *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for i, p := range d.read {
		sizes[i] = copy(bufs[i][offset:], p)
	}
	return len(d.read), d.err
}

func (d *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		d.written = append(d.written, slices.Clone(b[offset:]))
	}
	return len(bufs), d.err
}

func TestAB03_DeviceFiltersBothDirections(t *testing.T) {
	const offset = 16
	f := families[0]
	flt, _ := newFilter(t, testPolicy())
	allowedOut, refusedOut := tcpPacket(f.self, 40000, f.server, 22, flagSYN), tcpPacket(f.self, 40000, f.server, 23, flagSYN)
	allowedIn, refusedIn := tcpPacket(f.client, 50000, f.self, 443, flagSYN), tcpPacket(f.client, 50000, f.self, 442, flagSYN)
	inner := &fakeTUN{read: [][]byte{refusedOut, allowedOut, refusedOut}}
	d := Wrap(inner, flt)

	bufs, sizes := [][]byte{make([]byte, 100), make([]byte, 100), make([]byte, 100)}, make([]int, 3)
	if n, err := d.Read(bufs, sizes, offset); n != 3 || err != nil {
		t.Fatalf("read %d, %v", n, err)
	}
	if want := []int{0, len(allowedOut), 0}; !slices.Equal(sizes, want) {
		t.Fatalf("sizes %v, want %v", sizes, want)
	}

	padded := func(p []byte) []byte { return append(make([]byte, offset), p...) }
	if n, err := d.Write([][]byte{padded(refusedIn), padded(allowedIn), make([]byte, offset-1)}, offset); n != 3 || err != nil {
		t.Fatalf("write %d, %v", n, err)
	}
	if len(inner.written) != 1 || !slices.Equal(inner.written[0], allowedIn) {
		t.Fatalf("wrote %d packets", len(inner.written))
	}
	inner.err = errors.New("adapter gone")
	if n, err := d.Write([][]byte{padded(refusedIn)}, offset); n != 1 || err != nil {
		t.Fatalf("a refused packet reached the adapter: %d, %v", n, err)
	}
	if _, err := d.Write([][]byte{padded(allowedIn)}, offset); !errors.Is(err, inner.err) {
		t.Fatalf("lost error: %v", err)
	}
	if n, err := d.Read(bufs, sizes, offset); n != 3 || !errors.Is(err, inner.err) {
		t.Fatalf("read with an error: %d, %v", n, err)
	}
}
