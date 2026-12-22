package abuse

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/diag"
)

type cliCaller func(context.Context, string, string, any) (json.RawMessage, error)

func TestAB21_CLI_NetworkAndNotConnectedPreserveCredentialBoundary(t *testing.T) {
	const network = "11111111-2222-4333-8444-555555555555"
	var retained []byte
	var out, errout bytes.Buffer
	r := cli.Runner{Stdin: strings.NewReader("zhpa_" + strings.Repeat("A", 43) + "\n"), Stdout: &out, Stderr: &errout,
		Caller: cliCaller(func(_ context.Context, _, method string, payload any) (json.RawMessage, error) {
			p, ok := payload.(*cli.UpPayload)
			if !ok || method != "up" || len(p.PreauthKey) != 48 {
				t.Fatal("invalid enrollment handoff")
			}
			retained = p.PreauthKey
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatal("encode enrollment request")
			}
			defer clear(b)
			var wire struct {
				Network string `json:"network"`
			}
			if json.Unmarshal(b, &wire) != nil || wire.Network != network {
				t.Fatal("network binding lost in request")
			}
			return nil, &localclient.RemoteError{Code: "NOT_CONNECTED"}
		})}
	if code := r.Run(context.Background(), []string{"up", "--network", network, "--preauth-key-stdin", "--json"}); code == 0 || out.Len() != 0 || !strings.Contains(errout.String(), "keeps trying") {
		t.Fatal("not-connected operation reported success or lost retry explanation")
	}
	if len(retained) == 0 {
		t.Fatal("credential never handed off")
	}
	for _, b := range retained {
		if b != 0 {
			t.Fatal("CLI retained credential after not-connected result")
		}
	}
	if diag.ScanForSecretPatterns(context.Background(), &errout) != nil {
		t.Fatal("credential leaked to diagnostic output")
	}
}

func (f cliCaller) Call(ctx context.Context, s, m string, p any) (json.RawMessage, error) {
	return f(ctx, s, m, p)
}

func TestAB20_CLI_PermissionErrorsDoNotBypassSocket(t *testing.T) {
	for _, cmd := range [][]string{{"up"}, {"down"}, {"status"}, {"ping", "node-B"}} {
		var out, errout bytes.Buffer
		r := cli.Runner{Stdout: &out, Stderr: &errout, Caller: cliCaller(func(context.Context, string, string, any) (json.RawMessage, error) { return nil, syscall.EACCES })}
		if code := r.Run(context.Background(), cmd); code != 3 || out.Len() != 0 || !strings.Contains(errout.String(), "permission denied") {
			t.Fatalf("incorrect permission boundary result code=%d", code)
		}
	}
}

func TestAB21_CLI_RejectsRawSecretFlags(t *testing.T) {
	for _, cmd := range [][]string{{"up", "--preauth-key", "SYNTHETIC_SECRET_RAW"}, {"up", "--preauth-key=" + "SYNTHETIC_SECRET_RAW"}, {"--SYNTHETIC_SECRET_FLAG"}, {"ping", "node-B", "--count", "SYNTHETIC_SECRET_VALUE"}} {
		var out, errout bytes.Buffer
		r := cli.Runner{Stdout: &out, Stderr: &errout, Caller: cliCaller(func(context.Context, string, string, any) (json.RawMessage, error) {
			t.Fatal("invalid flags reached socket")
			return nil, nil
		})}
		if code := r.Run(context.Background(), cmd); code != 2 {
			t.Fatalf("code=%d", code)
		}
		if diag.ScanForSecretPatterns(context.Background(), &out) != nil || diag.ScanForSecretPatterns(context.Background(), &errout) != nil {
			t.Fatal("secret leaked")
		}
	}
}

func TestAB21_CLI_OutputAndErrorsRedactSecrets(t *testing.T) {
	for _, machine := range []bool{false, true} {
		for _, method := range []string{"up", "status", "down", "ping"} {
			var out, errout bytes.Buffer
			r := cli.Runner{Stdout: &out, Stderr: &errout, Caller: cliCaller(func(context.Context, string, string, any) (json.RawMessage, error) {
				return nil, &localclient.RemoteError{Code: "SYNTHETIC_SECRET_error"}
			})}
			args := []string{method}
			if method == "ping" {
				args = append(args, "node-B")
			}
			if machine {
				args = append(args, "--json")
			}
			if r.Run(context.Background(), args) != 1 {
				t.Fatal("unexpected remote failure status")
			}
			if diag.ScanForSecretPatterns(context.Background(), &out) != nil || diag.ScanForSecretPatterns(context.Background(), &errout) != nil {
				t.Fatal("secret leaked")
			}
		}
	}

	// Real localclient framing over in-memory connections (AB-21, AB-04):
	// error message, malformed JSON frame, and truncated frame carrying a synthetic key.
	syntheticKey := "zh" + "pa_" + "SYNTHETIC_SECRET_" + "cli_frame_00000000000000"
	frameCases := []struct {
		name  string
		write func(net.Conn)
	}{
		{
			name: "error_frame_message",
			write: func(conn net.Conn) {
				payload := []byte(`{"version":1,"ok":false,"error":{"code":"INTERNAL","message":"failed: ` + syntheticKey + `"}}`)
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
				_, _ = conn.Write(hdr[:])
				_, _ = conn.Write(payload)
			},
		},
		{
			name: "malformed_frame",
			write: func(conn net.Conn) {
				payload := []byte(`{"version":1,"ok":false,"error":{"code":"INTERNAL","message":"` + syntheticKey)
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
				_, _ = conn.Write(hdr[:])
				_, _ = conn.Write(payload)
			},
		},
		{
			name: "truncated_frame",
			write: func(conn net.Conn) {
				payload := []byte(`{"version":1,"ok":false,"error":{"code":"INTERNAL","message":"` + syntheticKey + `"}}`)
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)+32))
				_, _ = conn.Write(hdr[:])
				_, _ = conn.Write(payload)
			},
		},
	}

	for _, tc := range frameCases {
		for _, machine := range []bool{false, true} {
			for _, method := range []string{"up", "status", "down", "ping"} {
				name := tc.name + "/" + method
				if machine {
					name += "/json"
				}
				t.Run(name, func(t *testing.T) {
					var wg sync.WaitGroup
					client := localclient.Client{
						DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
							cConn, sConn := net.Pipe()
							wg.Add(1)
							go func() {
								defer wg.Done()
								defer func() { _ = sConn.Close() }()
								_ = sConn.SetDeadline(time.Now().Add(5 * time.Second))
								var reqHdr [4]byte
								if _, err := io.ReadFull(sConn, reqHdr[:]); err != nil {
									return
								}
								n := binary.BigEndian.Uint32(reqHdr[:])
								if n > localclient.MaxRequestBytes {
									return
								}
								buf := make([]byte, n)
								if _, err := io.ReadFull(sConn, buf); err != nil {
									return
								}
								tc.write(sConn)
							}()
							return cConn, nil
						},
					}
					var out, errout bytes.Buffer
					r := cli.Runner{Stdout: &out, Stderr: &errout, Caller: client}
					args := []string{method}
					if method == "ping" {
						args = append(args, "node-B")
					}
					if machine {
						args = append(args, "--json")
					}
					code := r.Run(context.Background(), args)
					wg.Wait()
					if code != 1 || out.Len() != 0 || errout.Len() == 0 {
						t.Fatalf("code=%d stdout=%q stderr=%q, want code=1 empty stdout nonempty stderr", code, out.String(), errout.String())
					}
					combined := out.String() + errout.String()
					for _, forbidden := range []string{syntheticKey, "SYNTHETIC_SECRET_", "zhpa_"} {
						if strings.Contains(combined, forbidden) {
							t.Fatal("CLI leaked synthetic key from localclient frame")
						}
					}
					if diag.ScanForSecretPatterns(context.Background(), &out) != nil || diag.ScanForSecretPatterns(context.Background(), &errout) != nil {
						t.Fatal("secret pattern leaked")
					}
				})
			}
		}
	}
}

func TestAB21_CLI_ADR099StatusStillRedactsSecrets(t *testing.T) {
	secret := "zhpa_" + strings.Repeat("A", 43)
	for _, machine := range []bool{false, true} {
		var out, errout bytes.Buffer
		r := cli.Runner{Stdout: &out, Stderr: &errout, Caller: cliCaller(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"connected","controllerConnected":true,"nodeID":"` + secret + `","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[]}`), nil
		})}
		args := []string{"status"}
		if machine {
			args = append(args, "--json")
		}
		if r.Run(context.Background(), args) != 0 {
			t.Fatal("valid status result was rejected")
		}
		if strings.Contains(out.String(), secret) || diag.ScanForSecretPatterns(context.Background(), &out) != nil || diag.ScanForSecretPatterns(context.Background(), &errout) != nil {
			t.Fatal("status output leaked a pre-auth key")
		}
	}
}

func TestAB01_CLI_EnrollmentFailuresSurfacedSafely(t *testing.T) {
	// CLI classification only; controller rejection/state invariants require integrated P1-13 evidence.
	for _, reason := range []string{"expired", "revoked", "consumed", "wrong-network", "approval-required"} {
		t.Run(reason, func(t *testing.T) {
			var out, errout bytes.Buffer
			r := cli.Runner{Stdin: strings.NewReader("zhpa_" + strings.Repeat("A", 43) + "\n"), Stdout: &out, Stderr: &errout, Caller: cliCaller(func(_ context.Context, _ string, m string, p any) (json.RawMessage, error) {
				up, ok := p.(*cli.UpPayload)
				if m != "up" || !ok || len(up.PreauthKey) != 48 {
					t.Fatal("enrollment request lost key")
				}
				return nil, &localclient.RemoteError{Code: "ENROLLMENT_FAILED"}
			})}
			if r.Run(context.Background(), []string{"up", "--preauth-key-stdin"}) != 5 || out.Len() != 0 {
				t.Fatal("enrollment failure was not surfaced")
			}
			if !strings.Contains(errout.String(), "enrollment rejected") {
				t.Fatal("no actionable error")
			}
			if diag.ScanForSecretPatterns(context.Background(), &errout) != nil {
				t.Fatal("secret leaked")
			}
		})
	}
}
