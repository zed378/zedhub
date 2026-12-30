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
	// Encoded from the agent's own type, so a renamed field fails here (ADR-191).
	const relayID = "11111111-2222-4333-8444-555555555555"
	check, err := json.Marshal(localapi.NetcheckResult{
		ControllerConnected: true, UDP: localapi.UDPReachable,
		IPv4:      localapi.NetcheckFamily{Mapping: "endpoint-independent", Address: "198.51.100.7:51820"},
		IPv6:      localapi.NetcheckFamily{Mapping: "indeterminate"},
		HomeRelay: relayID, HomeRelayState: localapi.RelayConnected,
		Relays:      []localapi.NetcheckRelay{{RelayID: relayID, Home: true, Answered: true, LatencyMS: 12.5}},
		PortMapping: localapi.NetcheckPortMapping{Active: true, Protocol: "nat_pmp", Address: "198.51.100.7:40000"},
	})
	if err != nil {
		t.Fatal("could not encode the netcheck result")
	}
	for _, tc := range []struct {
		name, method, stdin, reply string
		args                       []string
		payload                    any
	}{
		{"up-empty", "up", "", `{"state":"connected","nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"]}`, []string{"up"}, localapi.UpRequest{}},
		{"up-network", "up", "", `{"state":"connected"}`, []string{"up", "--network", "11111111-2222-4333-8444-555555555555"}, map[string]string{"network": "11111111-2222-4333-8444-555555555555"}},
		{"up-controller", "up", "", `{"state":"connected","nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"]}`, []string{"up", "--controller", "example.invalid/"}, localapi.UpRequest{ControllerURL: "https://example.invalid"}},
		{"up-key", "up", key + "\n", `{"state":"connected","nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"]}`, []string{"up", "--preauth-key-stdin"}, localapi.UpRequest{PreauthKey: key}},
		{"up-controller-key", "up", key + "\n", `{"state":"connected","nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"]}`, []string{"up", "--controller", "https://example.invalid/", "--preauth-key-stdin"}, localapi.UpRequest{ControllerURL: "https://example.invalid", PreauthKey: key}},
		{"down", "down", "", `{"state":"down"}`, []string{"down"}, localapi.DownRequest{}},
		{"status", "status", "", `{"state":"down","controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`, []string{"status"}, localapi.StatusRequest{}},
		{"netcheck", "netcheck", "", string(check), []string{"netcheck"}, struct{}{}},
		{"metrics", "metrics", "", `{"text":"zedhub_agent_gate_open 0\n"}`, []string{"metrics"}, struct{}{}},
		{"ping-defaults", "ping", "", `{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`, []string{"ping", "node-B"}, struct {
			Target    string `json:"target"`
			Count     int    `json:"count"`
			TimeoutMS int64  `json:"timeout_ms"`
			Family    string `json:"family"`
		}{"node-B", 4, 2000, "ipv4"}},
		{"ping-minimum", "ping", "", `{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`, []string{"ping", "fd00::3", "--count", "1", "--probe-timeout", "100ms", "--ipv6"}, struct {
			Target    string `json:"target"`
			Count     int    `json:"count"`
			TimeoutMS int64  `json:"timeout_ms"`
			Family    string `json:"family"`
		}{"fd00::3", 1, 100, "ipv6"}},
		{"ping-maximum", "ping", "", `{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`, []string{"ping", "100.64.0.3", "--count", "20", "--probe-timeout", "10s"}, struct {
			Target    string `json:"target"`
			Count     int    `json:"count"`
			TimeoutMS int64  `json:"timeout_ms"`
			Family    string `json:"family"`
		}{"100.64.0.3", 20, 10000, "ipv4"}},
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
		code    string
		exit    int
		message string
	}{
		{"INVALID_ARGUMENT", 2, "daemon rejected an invalid or unsupported operation"},
		{"PERMISSION_DENIED", 3, cli.PermissionText},
		{"NOT_ENROLLED", 5, "node is not enrolled; provide a pre-auth key via --preauth-key-file or --preauth-key-stdin"},
		{"ENROLLMENT_FAILED", 5, "enrollment rejected by controller (invalid, expired, revoked, or already consumed pre-auth key)"},
		{"CONTROLLER_UNREACHABLE", 4, "controller is unreachable; check the daemon controller configuration"},
		{"NOT_CONNECTED", 4, "overlay is not connected; the agent keeps trying; inspect daemon status"},
		{"PEER_NOT_FOUND", 6, "peer is not in your authorized peer list or has no active echo grant"},
		{"POLICY_DENIED", 6, "peer is not in your authorized peer list or has no active echo grant"},
		{"GATE_CLOSED", 1, "overlay packet gate is closed; inspect daemon status"},
		{"TIMEOUT", 7, "operation timed out"},
		{"UNIMPLEMENTED", 2, "daemon rejected an invalid or unsupported operation"},
		// ADR-152: scripts can tell a retryable refusal from a general failure.
		{"BUSY", 8, "daemon is busy with another operation; try again"},
		{"INTERNAL", 1, "daemon rejected the operation; inspect daemon status"},
		{"SYNTHETIC_SECRET_FUTURE_CODE", 1, "daemon rejected the operation; inspect daemon status"},
	} {
		for _, method := range []string{"up", "down", "status", "ping", "netcheck"} {
			for _, machine := range []bool{false, true} {
				t.Run(tc.code+"/"+method+map[bool]string{false: "/human", true: "/json"}[machine], func(t *testing.T) {
					response := localapi.Response{Error: &localapi.RPCError{Code: tc.code, Message: "SYNTHETIC_SECRET_remote_diagnostic"}}
					conn := &protocolConn{reply: bytes.NewReader(serverFrame(t, response))}
					var out, errout bytes.Buffer
					runner := cli.Runner{Stdout: &out, Stderr: &errout, Caller: localclient.Client{DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}}
					args := []string{method}
					if method == "ping" {
						args = append(args, "100.64.0.3")
					}
					if machine {
						args = append(args, "--json")
					}
					if got := runner.Run(context.Background(), args); got != tc.exit {
						t.Fatalf("exit=%d want=%d", got, tc.exit)
					}
					if out.Len() != 0 || errout.String() != "zedhub "+method+": "+tc.message+"\n" {
						t.Fatal("daemon failure did not produce only its fixed diagnostic on stderr")
					}
				})
			}
		}
	}
}

func TestMetricsOldDaemonRejectionConformance(t *testing.T) {
	for _, code := range []string{"INVALID_ARGUMENT", "UNIMPLEMENTED"} {
		conn := &protocolConn{reply: bytes.NewReader(serverFrame(t, localapi.ErrorResponse(code, "SYNTHETIC_UNKNOWN_OPERATION")))}
		client := localclient.Client{DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
		var out, errout bytes.Buffer
		runner := cli.Runner{Stdout: &out, Stderr: &errout, Caller: client}
		if exit := runner.Run(t.Context(), []string{"metrics"}); exit != 2 || out.Len() != 0 || errout.String() != "zedhub metrics: daemon rejected an invalid or unsupported operation\n" {
			t.Fatal("old daemon error did not preserve the known CLI failure")
		}
		body, err := localapi.ReadFrame(&conn.request, localapi.MaxRequestBytes)
		if err != nil {
			t.Fatal(err)
		}
		req, err := localapi.DecodeRequest(body)
		if err != nil || req.Method != "metrics" || string(req.Payload) != "{}" {
			t.Fatal("metrics compatibility request changed")
		}
	}
}

func TestAB04_CLI_LocalProtocolResponseConformance(t *testing.T) {
	// ADR-099 fixes the response field names and the socket envelope bounds the payload.
	for _, payload := range []string{`{}`, `{"state":"down","controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`, `{"state":"connected","nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32","fd00::2/128"],"controllerConnected":true,"gateOpen":true,"leaseExpires":1796428800,"peers":[]}`, `{"transmitted":1,"received":0,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0}`} {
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
