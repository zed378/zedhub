//go:build linux || darwin

package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixSocketLifecycleCommands(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	methods := []string{"up", "status", "down", "down", "up"}
	done := make(chan error, 1)
	go func() {
		state := "down"
		for _, method := range methods {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			err = func() error {
				defer func() { _ = conn.Close() }()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					return err
				}
				var h [4]byte
				if _, err := io.ReadFull(conn, h[:]); err != nil {
					return err
				}
				n := binary.BigEndian.Uint32(h[:])
				if n == 0 || n > 65536 {
					return io.ErrUnexpectedEOF
				}
				b := make([]byte, int(n))
				if _, err := io.ReadFull(conn, b); err != nil {
					return err
				}
				var req struct {
					Version int             `json:"version"`
					Method  string          `json:"method"`
					Payload json.RawMessage `json:"payload"`
				}
				if err := json.Unmarshal(b, &req); err != nil {
					return err
				}
				if req.Version != 1 || req.Method != method {
					return io.ErrUnexpectedEOF
				}
				if method == "up" {
					state = "connected"
				}
				if method == "down" {
					state = "down"
				}
				payload := `{"state":"` + state + `"}`
				if method == "status" {
					// ADR-099: status is rejected unless every field is present.
					payload = `{"state":"` + state + `","controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`
				}
				response := []byte(`{"version":1,"ok":true,"payload":` + payload + `}`)
				binary.BigEndian.PutUint32(h[:], uint32(len(response)))
				_, err := io.Copy(conn, io.MultiReader(bytes.NewReader(h[:]), bytes.NewReader(response)))
				return err
			}()
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for _, method := range methods {
		var out, errout bytes.Buffer
		if code := (Runner{Stdout: &out, Stderr: &errout}).Run(context.Background(), []string{method, "--socket", socket}); code != 0 {
			_ = listener.Close()
			t.Logf("fake server: %v", <-done)
			t.Fatalf("%s exit=%d stderr=%s", method, code, &errout)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
