package localclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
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
	// The daemon side accepts the same optional whitespace.
	if _, err := ReadResponse(bytes.NewReader(frame(`{"version":1,"ok":true,"payload": {"state":"down"}}`))); err != nil {
		t.Fatalf("whitespace before the payload refused: %v", err)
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
		n := binary.BigEndian.Uint32(h[:])
		if n == 0 || n > MaxRequestBytes {
			done <- ErrProtocol
			return
		}
		b := make([]byte, n)
		_, err = io.ReadFull(server, b)
		if err == nil {
			var request struct {
				Version uint32          `json:"version"`
				Method  string          `json:"method"`
				Payload json.RawMessage `json:"payload"`
			}
			if json.Unmarshal(b, &request) != nil || request.Version != 1 || request.Method != "down" || string(request.Payload) != "{}" {
				err = ErrProtocol
			}
		}
		if err == nil {
			_, err = server.Write(frame(`{"version":1,"ok":true,"payload":{"state":"down"}}`))
		}
		done <- err
	}()
	c := Client{DialContext: func(_ context.Context, network, socket string) (net.Conn, error) {
		if network != "unix" || socket != "/tmp/test.sock" {
			t.Fatal("incorrect local socket destination")
		}
		return client, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if result, err := c.Call(ctx, "/tmp/test.sock", "down", struct{}{}); err != nil || string(result) != `{"state":"down"}` {
		t.Fatal("local call lost the response payload or failed")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c.DialContext = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("cancelled request attempted a dial")
		return nil, context.Canceled
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if result, err := c.Call(ctx, "/tmp/test.sock", "status", struct{}{}); !errors.Is(err, context.Canceled) || result != nil {
		t.Fatal("cancelled request did not preserve cancellation and discard its result")
	}
}

// P1-12: cancellation must release an active socket, not only reject a cancelled context.
type cancellationConn struct {
	net.Conn
	read    bool
	entered chan struct{}
	once    sync.Once
}

func (c *cancellationConn) Read(b []byte) (int, error) {
	if c.read {
		c.once.Do(func() { close(c.entered) })
	}
	return c.Conn.Read(b)
}

func (c *cancellationConn) Write(b []byte) (int, error) {
	if !c.read {
		c.once.Do(func() { close(c.entered) })
	}
	return c.Conn.Write(b)
}

func TestCallCancellationWhileBlocked(t *testing.T) {
	for _, read := range []bool{false, true} {
		name := "write"
		if read {
			name = "read"
		}
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			conn := &cancellationConn{Conn: client, read: read, entered: make(chan struct{})}
			ctx, cancel := context.WithCancel(context.Background())
			finished, peerDone := make(chan struct{}), make(chan struct{})
			var result json.RawMessage
			var callErr error
			c := Client{DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
			if read {
				go func() {
					defer close(peerDone)
					// Drain the request so Call reaches the response read; never reply.
					_, _ = io.Copy(io.Discard, server)
				}()
			} else {
				close(peerDone)
			}
			go func() {
				defer close(finished)
				result, callErr = c.Call(ctx, "/tmp/test.sock", "status", struct{}{})
			}()
			t.Cleanup(func() {
				cancel()
				_ = client.Close()
				_ = server.Close()
				for _, done := range []chan struct{}{finished, peerDone} {
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("socket test worker did not stop")
					}
				}
			})
			select {
			case <-conn.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("call never reached the blocked socket operation")
			}
			cancel()
			select {
			case <-finished:
				if !errors.Is(callErr, context.Canceled) || result != nil {
					t.Fatal("active call lost cancellation or returned a payload")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cancellation did not release the blocked socket")
			}
		})
	}
}

func FuzzLocalClientResponse(f *testing.F) {
	f.Add(frame(`{"version":1,"ok":true,"payload":{"state":"down"}}`))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ReadResponse(bytes.NewReader(b)) })
}

func TestCallKnowsEveryCommand(t *testing.T) {
	dialed := errors.New("dialed")
	c := Client{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, dialed }}
	for method, want := range map[string]bool{"up": true, "down": true, "status": true, "ping": true, "netcheck": true, "metrics": true, "exit": true, "other": false} {
		if _, err := c.Call(context.Background(), "socket", method, struct{}{}); errors.Is(err, dialed) != want {
			t.Errorf("%s: %v", method, err)
		}
	}
}
