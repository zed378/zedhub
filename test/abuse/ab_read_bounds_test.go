package abuse

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
)

// AB-04: oversized lengths must be refused before reading or allocating a body.
func TestAB04_ReadBoundsLocalFrames(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit uint32
		read  func(*bytes.Reader) error
		want  error
	}{
		{"request", localapi.MaxRequestBytes, func(r *bytes.Reader) error {
			_, err := localapi.ReadFrame(r, localapi.MaxRequestBytes)
			return err
		}, localapi.ErrFrameTooLarge},
		{"response", localclient.MaxResponseBytes, func(r *bytes.Reader) error {
			_, err := localclient.ReadResponse(r)
			return err
		}, localclient.ErrProtocol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var frame [5]byte
			binary.BigEndian.PutUint32(frame[:4], tc.limit+1)
			r := bytes.NewReader(frame[:])
			if err := tc.read(r); !errors.Is(err, tc.want) {
				t.Fatalf("oversized frame: %v", err)
			}
			if r.Len() != 1 {
				t.Fatal("oversized frame consumed body bytes")
			}
		})
	}
}

// AB-04: ADR-097/101/093 and ADR-046 limits apply before JSON/protobuf parsing.
func TestAB04_ReadBoundsParsers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
		seed  string
		parse func([]byte) error
	}{
		{"agent_config", 4 << 10, `{"controllerID":"synthetic-controller","caFile":"/ca"}`, func(b []byte) error { _, err := config.Parse(b); return err }},
		{"identity", identity.MaxBytes, `{"version":1,"controller_id":"synthetic-controller","network_id":"11111111-1111-4111-8111-111111111111","node_id":"22222222-2222-4222-8222-222222222222","client_op_id":"AQ=="}`, func(b []byte) error { _, err := identity.Parse(b); return err }},
		{"pending_identity", identity.MaxBytes, `{"version":1,"controller_id":"synthetic-controller","network_id":"11111111-1111-4111-8111-111111111111","client_op_id":"AQ=="}`, func(b []byte) error { _, err := identity.ParsePending(b); return err }},
		{"proxy_config", 4 << 10, `{"url":"http://proxy.example:8080"}`, func(b []byte) error { _, err := control.ParseProxyConfig(b, nil); return err }},
		{"local_request", localapi.MaxRequestBytes, `{"version":1,"method":"status","payload":{}}`, func(b []byte) error { _, err := localapi.DecodeRequest(b); return err }},
		{"local_response", localclient.MaxResponseBytes, `{}`, func(b []byte) error { return localclient.Decode(b, new(any)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := append([]byte(tc.seed), bytes.Repeat([]byte{' '}, tc.limit-len(tc.seed))...)
			if err := tc.parse(b); err != nil {
				t.Fatalf("valid input at exact bound: %v", err)
			}
			if err := tc.parse(append(b, ' ')); err == nil {
				t.Fatal("accepted one byte over the documented bound")
			}
		})
	}
}

func TestAB04_ReadBoundsControlWire(t *testing.T) {
	b := bytes.Repeat([]byte{' '}, controlproto.MaxControlMessageBytes+1)
	if _, err := controlproto.DecodeAgentMessage(b); !errors.Is(err, controlproto.ErrMessageTooLarge) {
		t.Fatalf("agent size guard: %v", err)
	}
	if _, err := controlproto.DecodeControllerMessage(b); !errors.Is(err, controlproto.ErrMessageTooLarge) {
		t.Fatalf("controller size guard: %v", err)
	}
}

// AB-04: CONNECT headers have a separate ceiling and must not consume TLS bytes.
func TestAB04_ReadBoundsConnectHeaders(t *testing.T) {
	const limit = 16 << 10 // ADR-050/081, control.maxProxyResponseBytes.
	prefix := "HTTP/1.1 200 OK\r\nX-Padding: "
	header := prefix + strings.Repeat("x", limit-len(prefix)-4) + "\r\n\r\n"
	r := bytes.NewReader([]byte(header + "tunnel"))
	if err := control.ParseHTTPConnectResponse(r); err != nil || r.Len() != len("tunnel") {
		t.Fatalf("exact bound or tunnel preservation failed: err=%v remaining=%d", err, r.Len())
	}
	header = prefix + strings.Repeat("x", limit-len(prefix)-3) + "\r\n\r\n"
	r = bytes.NewReader([]byte(header))
	if err := control.ParseHTTPConnectResponse(r); !errors.Is(err, control.ErrProxyConnectFailed) {
		t.Fatalf("oversized CONNECT header: %v", err)
	}
	if r.Len() != 1 {
		t.Fatal("CONNECT reader read past its byte ceiling")
	}
}

// AB-04: ADR-121 bounds operator TLS files, including the companion private key.
func TestAB04_ReadBoundsTLSFiles(t *testing.T) {
	const limit = 64 << 10
	path := filepath.Join(t.TempDir(), "synthetic-tls-input")
	for _, size := range []int{limit, limit + 1} {
		if err := os.WriteFile(path, bytes.Repeat([]byte{'x'}, size), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := serve.ReadTLSFile(path)
		if size == limit {
			if err != nil || len(b) != limit {
				t.Fatalf("exact bound: len=%d err=%v", len(b), err)
			}
		} else if !errors.Is(err, store.ErrInvalidInput) || b != nil {
			t.Fatalf("oversized file returned data or wrong error: len=%d err=%v", len(b), err)
		}
	}
}
