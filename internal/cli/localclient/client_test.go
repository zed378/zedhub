package localclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func frame(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

func TestDecodeResponseBoundsAndStrictness(t *testing.T) {
	for _, s := range []string{
		`{}`, `null`, `{"version":2,"ok":true,"payload":{}}`,
		`{"version":1,"ok":true,"payload":{},"extra":1}`,
		`{"version":1,"ok":true,"payload":{}} {}`,
		`{"version":1,"ok":false}`, `{"version":1,"ok":true,"error":{"code":"INTERNAL","message":"safe"}}`,
	} {
		if _, err := ReadResponse(bytes.NewReader(frame(s))); err == nil {
			t.Errorf("accepted invalid response %s", s)
		}
	}
	for _, b := range [][]byte{{0, 0, 0, 0}, {0, 16, 0, 1}, {0, 0, 0, 4, '{'}, {1}} {
		if _, err := ReadResponse(bytes.NewReader(b)); err == nil {
			t.Fatal("accepted bad frame")
		}
	}
	got, err := ReadResponse(bytes.NewReader(frame(`{"version":1,"ok":true,"payload":{"state":"down"}}`)))
	if err != nil || string(got) != `{"state":"down"}` {
		t.Fatalf("response=%s err=%v", got, err)
	}
	_, err = ReadResponse(bytes.NewReader(frame(`{"version":1,"ok":false,"error":{"code":"INTERNAL","message":"SYNTHETIC_SECRET_remote"}}`)))
	if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
		t.Fatal("unsafe remote error")
	}
}

func TestCallWireAndCancellation(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	done := make(chan error, 1)
	go func() {
		var h [4]byte
		_, err := io.ReadFull(server, h[:])
		if err != nil {
			done <- err
			return
		}
		b := make([]byte, binary.BigEndian.Uint32(h[:]))
		_, err = io.ReadFull(server, b)
		if err == nil && !bytes.Contains(b, []byte(`"version":1`)) {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			_, err = server.Write(frame(`{"version":1,"ok":true,"payload":{"state":"down"}}`))
		}
		done <- err
	}()
	c := Client{DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.Call(ctx, "/tmp/test.sock", "down", struct{}{}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c.DialContext = func(context.Context, string, string) (net.Conn, error) { return a, nil }
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := c.Call(ctx, "/tmp/test.sock", "status", struct{}{}); err == nil {
		t.Fatal("accepted cancelled request")
	}
	_ = a.Close()
}

func FuzzLocalClientResponse(f *testing.F) {
	f.Add(frame(`{"version":1,"ok":true,"payload":{"state":"down"}}`))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ReadResponse(bytes.NewReader(b)) })
}
