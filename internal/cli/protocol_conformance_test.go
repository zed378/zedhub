package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/cli/localclient"
)

// P1-12 keeps localapi imports in tests: its Linux package also owns the
// privileged listener and peer-credential checks (ADR-044, ADR-059).
type protocolConn struct {
	request bytes.Buffer
	reply   *bytes.Reader
}

func (c *protocolConn) Read(b []byte) (int, error)     { return c.reply.Read(b) }
func (c *protocolConn) Write(b []byte) (int, error)    { return c.request.Write(b) }
func (*protocolConn) Close() error                     { return nil }
func (*protocolConn) LocalAddr() net.Addr              { return &net.UnixAddr{Net: "unix"} }
func (*protocolConn) RemoteAddr() net.Addr             { return &net.UnixAddr{Net: "unix"} }
func (*protocolConn) SetDeadline(time.Time) error      { return nil }
func (*protocolConn) SetReadDeadline(time.Time) error  { return nil }
func (*protocolConn) SetWriteDeadline(time.Time) error { return nil }

func serverFrame(t testing.TB, response localapi.Response) []byte {
	t.Helper()
	b, err := localapi.EncodeResponse(response)
	if err != nil {
		t.Fatal("server could not encode response")
	}
	var framed bytes.Buffer
	if err := localapi.WriteFrame(&framed, b, localapi.MaxResponseBytes); err != nil {
		t.Fatal("server could not frame response")
	}
	return framed.Bytes()
}

func sameJSON(t *testing.T, got, want []byte) {
	t.Helper()
	var a, b any
	if json.Unmarshal(got, &a) != nil || json.Unmarshal(want, &b) != nil || !reflect.DeepEqual(a, b) {
		// Do not print request bodies containing transient enrollment input (AB-21).
		t.Fatal("client and server JSON encodings differ")
	}
}

func TestAB04_CLI_LocalProtocolRequestConformance(t *testing.T) {
	if localclient.MaxRequestBytes != localapi.MaxRequestBytes || localclient.MaxResponseBytes != localapi.MaxResponseBytes {
		t.Fatal("client and server framing limits differ")
	}
	key := "zhpa_" + strings.Repeat("A", 43)
	for _, tc := range []struct {
		name, method, stdin, reply string
		args                       []string
		payload                    any
	}{
		{"up-empty", "up", "", `{"state":"connected"}`, []string{"up"}, localapi.UpRequest{}},
		{"up-controller", "up", "", `{"state":"connected"}`, []string{"up", "--controller", "https://example.invalid/control"}, localapi.UpRequest{ControllerURL: "https://example.invalid/control"}},
		{"up-key", "up", key + "\n", `{"state":"connected"}`, []string{"up", "--preauth-key-stdin"}, localapi.UpRequest{PreauthKey: key}},
		{"up-controller-key", "up", key + "\n", `{"state":"connected"}`, []string{"up", "--controller", "https://example.invalid/control", "--preauth-key-stdin"}, localapi.UpRequest{ControllerURL: "https://example.invalid/control", PreauthKey: key}},
		{"down", "down", "", `{"state":"down"}`, []string{"down"}, localapi.DownRequest{}},
		{"status", "status", "", `{"state":"down"}`, []string{"status"}, localapi.StatusRequest{}},
		{"ping-defaults", "ping", "", `{"transmitted":1,"received":1,"probes":[{"seq":1,"peer_ip":"100.64.0.3","rtt_ns":1,"transport":"direct","status":"ok"}]}`, []string{"ping", "node-B"}, localapi.PingRequest{Target: "node-B", Count: 4, TimeoutMS: 2000}},
		{"ping-minimum", "ping", "", `{"transmitted":1,"received":1,"probes":[{"seq":1,"peer_ip":"fd00::3","rtt_ns":1,"transport":"direct","status":"ok"}]}`, []string{"ping", "fd00::3", "--count", "1", "--probe-timeout", "100ms"}, localapi.PingRequest{Target: "fd00::3", Count: 1, TimeoutMS: 100}},
		{"ping-maximum", "ping", "", `{"transmitted":1,"received":1,"probes":[{"seq":1,"peer_ip":"100.64.0.3","rtt_ns":1,"transport":"direct","status":"ok"}]}`, []string{"ping", "100.64.0.3", "--count", "20", "--probe-timeout", "10s"}, localapi.PingRequest{Target: "100.64.0.3", Count: 20, TimeoutMS: 10000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &protocolConn{reply: bytes.NewReader(serverFrame(t, localapi.Response{OK: true, Payload: json.RawMessage(tc.reply)}))}
			client := localclient.Client{DialContext: func(_ context.Context, network, socket string) (net.Conn, error) {
				if network != "unix" || socket != localclient.DefaultSocket {
					t.Fatal("CLI used unexpected local transport")
				}
				return conn, nil
			}}
			runner := cli.Runner{Stdin: strings.NewReader(tc.stdin), Caller: client}
			if runner.Run(context.Background(), tc.args) != 0 {
				t.Fatal("CLI rejected a server-encoded success response")
			}
			body, err := localapi.ReadFrame(&conn.request, localapi.MaxRequestBytes)
			if err != nil || conn.request.Len() != 0 {
				t.Fatal("client request framing differs from server")
			}
			defer clear(body)
			request, err := localapi.DecodeRequest(body)
			if err != nil || request.Method != tc.method || request.Version != localapi.ProtocolVersion {
				t.Fatal("server rejected CLI request")
			}
			payload, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal("could not encode expected server payload")
			}
			defer clear(payload)
			sameJSON(t, request.Payload, payload)
		})
	}
}

func TestAB21_CLI_LocalProtocolErrorConformance(t *testing.T) {
	// The complete P1-11 section 09 catalog plus future-code handling. Exercise
	// server encoding through the real client before checking P1-12 exit codes.
	for _, tc := range []struct {
		code string
		exit int
	}{
		{"INVALID_ARGUMENT", 2}, {"PERMISSION_DENIED", 3}, {"NOT_ENROLLED", 5},
		{"ENROLLMENT_FAILED", 5}, {"CONTROLLER_UNREACHABLE", 4}, {"PEER_NOT_FOUND", 6},
		{"POLICY_DENIED", 6}, {"GATE_CLOSED", 1}, {"TIMEOUT", 7}, {"UNIMPLEMENTED", 2},
		{"BUSY", 1}, {"INTERNAL", 1}, {"SYNTHETIC_SECRET_FUTURE_CODE", 1},
	} {
		for _, machine := range []bool{false, true} {
			t.Run(tc.code+map[bool]string{false: "/human", true: "/json"}[machine], func(t *testing.T) {
				response := localapi.Response{Error: &localapi.RPCError{Code: tc.code, Message: "SYNTHETIC_SECRET_remote_diagnostic"}}
				conn := &protocolConn{reply: bytes.NewReader(serverFrame(t, response))}
				var out, errout bytes.Buffer
				runner := cli.Runner{Stdout: &out, Stderr: &errout, Caller: localclient.Client{DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}}
				args := []string{"status"}
				if machine {
					args = append(args, "--json")
				}
				if got := runner.Run(context.Background(), args); got != tc.exit {
					t.Fatalf("exit=%d want=%d", got, tc.exit)
				}
				if out.Len() != 0 || errout.Len() == 0 || strings.Contains(errout.String(), "SYNTHETIC_SECRET") {
					t.Fatal("daemon failure was not surfaced safely")
				}
			})
		}
	}
}

func TestAB04_CLI_LocalProtocolResponseConformance(t *testing.T) {
	// Payload shapes remain provisional under PG-33; only the defined envelope
	// and framing are authoritative. Check exact payload preservation here.
	for _, payload := range []string{`{}`, `{"state":"down"}`, `{"state":"connected","node_id":"node-A","addresses":["100.64.0.2/32","fd00::2/128"]}`, `{"transmitted":1,"received":0,"probes":[]}`} {
		b := serverFrame(t, localapi.Response{OK: true, Payload: json.RawMessage(payload)})
		got, err := localclient.ReadResponse(bytes.NewReader(b))
		if err != nil {
			t.Fatal("client rejected server response")
		}
		sameJSON(t, got, []byte(payload))
	}
	reader := bytes.NewReader([]byte{0, 16, 0, 1})
	if _, err := localclient.ReadResponse(reader); err == nil {
		t.Fatal("client accepted oversized server frame")
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatal("unexpected frame reader position")
	}
}
