// Package localclient implements the bounded P1-11 local socket client (P1-12).
package localclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	DefaultSocket    = "/run/zedhub/agent.sock"
	MaxRequestBytes  = 64 << 10 // Initial value, P1-11 section 09.
	MaxResponseBytes = 1 << 20  // Initial value, P1-11 section 09.
)

var ErrProtocol = errors.New("invalid local daemon response or protocol version")

// AB-21: preserve error classification without formatting dependency paths or text.
type diagnosticError struct{ cause error }

func (*diagnosticError) Error() string                { return "local socket operation failed" }
func (e *diagnosticError) Unwrap() error              { return e.cause }
func (e *diagnosticError) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, e.Error()) }

func safeDiagnostic(err error) error {
	if err == nil {
		return nil
	}
	return &diagnosticError{cause: err}
}

// RemoteError retains only a machine code, never an untrusted daemon diagnostic (AB-21).
type RemoteError struct{ Code string }

func (e *RemoteError) Error() string { return "local daemon rejected request" }

type Client struct {
	DialContext func(context.Context, string, string) (net.Conn, error)
}

// Call opens one AF_UNIX connection with no alternative transport (ADR-044).
func (c Client) Call(ctx context.Context, socket, method string, payload any) (result json.RawMessage, err error) {
	defer func() { err = safeDiagnostic(err) }()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	switch method {
	case "up", "down", "status", "ping", "netcheck", "exit":
	default:
		return nil, errors.New("unsupported local method")
	}
	p, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("encode local request")
	}
	defer clear(p)
	request, err := json.Marshal(struct {
		Version uint32          `json:"version"`
		Method  string          `json:"method"`
		Payload json.RawMessage `json:"payload"`
	}{1, method, p})
	if err != nil {
		return nil, errors.New("encode local request")
	}
	defer clear(request)
	requestLength := len(request)
	if requestLength <= 0 || requestLength > MaxRequestBytes {
		return nil, errors.New("local request exceeds limit")
	}
	dial := c.DialContext
	if dial == nil {
		dial = dialLocal
	}
	conn, err := dial(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer func() {
		closeErr := conn.Close()
		if err == nil && closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			err = errors.New("close local socket")
		}
	}()
	deadline := time.Now().Add(60 * time.Second) // P1-11 total operation ceiling, initial value.
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	joined := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = conn.Close(); close(joined) })
	defer func() {
		if !stop() {
			<-joined
		}
		if ctx.Err() != nil {
			result = nil
			err = ctx.Err()
		}
	}()
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(requestLength))
	if err = writeAll(conn, header[:]); err == nil {
		err = writeAll(conn, request)
	}
	clear(p)
	clear(request)
	if w, ok := payload.(interface{ Wipe() }); ok {
		w.Wipe()
	}
	if err != nil {
		return nil, err
	}
	return ReadResponse(conn)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// Decode rejects unknown and repeated fields, repaired text and trailing tokens
// without echoing input (AB-04/21).
func Decode(b []byte, dst any) error {
	if len(b) == 0 || len(b) > MaxResponseBytes || bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return ErrProtocol
	}
	if strictjson.Check(b) != nil {
		return ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return ErrProtocol
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrProtocol
	}
	return nil
}

// ReadResponse validates the length before allocation (P1-11, AB-04).
func ReadResponse(r io.Reader) (result json.RawMessage, err error) {
	defer func() { err = safeDiagnostic(err) }()
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > MaxResponseBytes {
		return nil, ErrProtocol
	}
	b := make([]byte, int(n))
	defer clear(b)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	var response struct {
		Version uint32          `json:"version"`
		OK      *bool           `json:"ok"`
		Payload json.RawMessage `json:"payload"`
		Error   *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := Decode(b, &response); err != nil {
		return nil, err
	}
	if response.Version != 1 || response.OK == nil {
		return nil, ErrProtocol
	}
	if !*response.OK {
		if response.Error == nil || response.Error.Code == "" || len(response.Payload) != 0 {
			return nil, ErrProtocol
		}
		return nil, &RemoteError{Code: response.Error.Code}
	}
	if response.Error != nil || !bytes.HasPrefix(bytes.TrimSpace(response.Payload), []byte{'{'}) {
		return nil, ErrProtocol
	}
	return response.Payload, nil
}
