package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAB21_AuditClientDiagnostics(t *testing.T) {
	const canary = "synthetic-private-origin"
	c := &Client{endpoint: &ControllerEndpoint{Origin: canary}}
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("client", "client", c)
	cause := errors.New(canary)
	err := sanitizeTransportError("dial control", cause)
	for _, text := range []string{fmt.Sprintf("%v %#v %+v", c, c, c), logs.String(), fmt.Sprintf("%v %#v %+v", err, err, err)} {
		if strings.Contains(text, canary) {
			t.Error("diagnostics exposed dependency text or origin")
		}
	}
	if !errors.Is(err, cause) {
		t.Error("typed cause lost")
	}
}

func TestAB10_AuditConnectCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = readHTTPHeaderBlock(conn, maxProxyResponseBytes); err == nil {
			_, err = io.WriteString(conn, "HTTP/1.1 200")
		}
		cancel()
		var b [1]byte
		_, readErr := conn.Read(b[:])
		// AB-10: EOF and platform-specific reset both prove peer closure;
		// a deadline timeout means cancellation failed to interrupt the socket.
		var netErr net.Error
		if err == nil && (readErr == nil || errors.As(readErr, &netErr) && netErr.Timeout()) {
			err = fmt.Errorf("canceled client did not close connection: %w", readErr)
		}
		serverDone <- err
	}()
	conn, dialErr := DialHTTPConnect(ctx, &ProxyConfig{ProxyScheme: "http", ProxyAddr: ln.Addr().String()}, "controller.example:443")
	if conn != nil {
		_ = conn.Close()
		t.Error("canceled CONNECT succeeded")
	}
	if !errors.Is(dialErr, ErrProxyConnectFailed) {
		t.Errorf("unexpected error: %v", dialErr)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}
