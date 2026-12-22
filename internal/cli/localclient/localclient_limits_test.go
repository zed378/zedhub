package localclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// TestAB04_LimitCallRequestByteBoundary verifies Client.Call accepts an encoded
// request of exactly MaxRequestBytes and rejects MaxRequestBytes+1 before
// dialing the daemon socket (P1-11, P1-12, AB-04).
func TestAB04_LimitCallRequestByteBoundary(t *testing.T) {
	const method = "status"
	buildPayload := func(target int) map[string]string {
		empty, err := json.Marshal(struct {
			Version uint32          `json:"version"`
			Method  string          `json:"method"`
			Payload json.RawMessage `json:"payload"`
		}{1, method, []byte(`{"p":""}`)})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"p": strings.Repeat("x", target-len(empty))}
	}

	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		var hdr [4]byte
		_, err := io.ReadFull(server, hdr[:])
		if err == nil {
			n := binary.BigEndian.Uint32(hdr[:])
			if n != MaxRequestBytes {
				err = ErrProtocol
			} else {
				_, err = io.CopyN(io.Discard, server, int64(n))
			}
		}
		if err == nil {
			_, err = server.Write(frame(`{"version":1,"ok":true,"payload":{"state":"down"}}`))
		}
		_ = server.Close()
		done <- err
	}()

	c := Client{DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.Call(ctx, "/tmp/test.sock", method, buildPayload(MaxRequestBytes)); err != nil {
		t.Fatalf("Call rejected request at MaxRequestBytes: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server check failed: %v", err)
	}

	c.DialContext = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("oversized request dialed the local socket")
		return nil, context.Canceled
	}
	if _, err := c.Call(ctx, "/tmp/test.sock", method, buildPayload(MaxRequestBytes+1)); err == nil {
		t.Fatalf("Call accepted request at MaxRequestBytes+1")
	}
}

// TestAB04_LimitReadResponseAndDecodeByteBoundary verifies ReadResponse and Decode
// accept a valid JSON response padded to MaxResponseBytes and reject
// MaxResponseBytes+1 (P1-11, P1-12, AB-04).
func TestAB04_LimitReadResponseAndDecodeByteBoundary(t *testing.T) {
	const base = `{"version":1,"ok":true,"payload":{"state":"down"}}`
	atLimit := base + strings.Repeat(" ", MaxResponseBytes-len(base))
	if _, err := ReadResponse(bytes.NewReader(frame(atLimit))); err != nil {
		t.Fatalf("ReadResponse rejected valid response at MaxResponseBytes: %v", err)
	}
	over := atLimit + " "
	if _, err := ReadResponse(bytes.NewReader(frame(over))); err == nil {
		t.Fatalf("ReadResponse accepted valid response at MaxResponseBytes+1")
	}

	var dst struct {
		Version uint32          `json:"version"`
		OK      bool            `json:"ok"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := Decode([]byte(atLimit), &dst); err != nil {
		t.Fatalf("Decode rejected valid response at MaxResponseBytes: %v", err)
	}
	if err := Decode([]byte(over), &dst); err == nil {
		t.Fatalf("Decode accepted valid response at MaxResponseBytes+1")
	}
}
