package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-21, ADR-125: clean receive termination keeps its category without
// exposing diagnostic text or details supplied by the peer or dependency.
func TestAB21_StreamReaderTerminalErrors(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_recv_boundary"
	unsafeStatus, err := status.New(codes.Unavailable, canary).WithDetails(&errdetails.DebugInfo{Detail: canary})
	if err != nil {
		t.Fatal("construct status details")
	}
	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
		eof  bool
	}{
		{"clean EOF", io.EOF, codes.Unknown, true},
		{"canceled", context.Canceled, codes.Canceled, false},
		{"wrapped cancellation", fmt.Errorf("%s: %w", canary, context.Canceled), codes.Canceled, false},
		{"deadline", context.DeadlineExceeded, codes.DeadlineExceeded, false},
		{"truncated receive", io.ErrUnexpectedEOF, codes.Internal, false},
		{"long invalid UTF8 diagnostic", errors.New(strings.Repeat(canary, 1024) + "\xff"), codes.Internal, false},
		{"status with details", unsafeStatus.Err(), codes.Unavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := &hygieneStream{ctx: t.Context(), err: tc.err}
			received := startStreamReader(stream)
			select {
			case result, ok := <-received:
				if !ok || result.msg != nil {
					t.Fatal("missing terminal receive result")
				}
				if tc.eof {
					if result.err != io.EOF {
						t.Fatalf("clean EOF became %v", result.err)
					}
				} else if status.Code(result.err) != tc.code {
					t.Fatalf("receive code = %v, want %v", status.Code(result.err), tc.code)
				}
				if result.err == nil || strings.Contains(result.err.Error(), canary) || len(status.Convert(result.err).Details()) != 0 {
					t.Fatal("terminal receive exposed diagnostics or lost its error")
				}
			case <-time.After(time.Second):
				t.Fatal("terminal receive did not finish")
			}
			select {
			case _, ok := <-received:
				if ok {
					t.Fatal("reader continued after terminal receive")
				}
			case <-time.After(time.Second):
				t.Fatal("terminal receive did not close reader")
			}
		})
	}
}

// ADR-125, ADR-150: an early client half-close must reach the stream observer
// as EOF and the peer as Canceled with a fixed message (AB-21).
func TestAB21_ConnectClientEOFDuringHandshake(t *testing.T) {
	for _, stage := range []string{"hello", "challenge request"} {
		t.Run(stage, func(t *testing.T) {
			adm := NewAdmissionController(nil)
			svc := &controlService{
				admission: adm, registry: NewStreamRegistry(4, adm),
				handshakeDeadline: time.Second, writeDeadline: time.Second,
			}
			stream := &hygieneStream{ctx: t.Context(), err: io.EOF}
			if stage == "challenge request" {
				stream.msgs = []*controlv1.AgentMessage{{Payload: &controlv1.AgentMessage_Hello{
					Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
				}}}
			}
			err := svc.Connect(stream)
			if !errors.Is(err, io.EOF) {
				t.Fatalf("Connect half-close = %v, want EOF", err)
			}
			if st := status.Convert(err); st.Code() != codes.Canceled || st.Message() != "stream closed by client" {
				t.Fatalf("half-close status = %v", st)
			}
			if adm.Snapshot().ActiveStreams != 0 || adm.Snapshot().ActiveHelloHandlers != 0 {
				t.Fatal("client half-close retained admission slots")
			}
		})
	}
}
