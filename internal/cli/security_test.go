package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/strictjson"
)

func TestOpaquePreauthKeyNeverAppearsInOutput(t *testing.T) {
	key := "zhpa_" + strings.Repeat("A", 43)
	for _, machine := range []bool{false, true} {
		var out, errout bytes.Buffer
		r := Runner{Stdin: strings.NewReader(key + "\n"), Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"connected","controllerConnected":true,"nodeID":"` + key + `","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[]}`), nil
		})}
		args := []string{"up", "--preauth-key-stdin"}
		if machine {
			args = append(args, "--json")
		}
		if code := r.Run(context.Background(), args); code != 0 {
			t.Fatalf("up=%d", code)
		}
		if strings.Contains(out.String(), key) {
			t.Fatal("opaque key leaked in success output")
		}
	}
}

func TestStdinCancellationStopsRead(t *testing.T) {
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close() }()
	defer func() { _ = writer.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- (Runner{Stdin: reader, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			t.Error("cancelled stdin reached daemon")
			return nil, nil
		})}).Run(ctx, []string{"up", "--preauth-key-stdin"})
	}()
	cancel()
	select {
	case code := <-done:
		if code != 7 {
			t.Errorf("cancelled stdin exit=%d", code)
		}
	case <-time.After(time.Second):
		t.Error("stdin ignored cancellation")
		_ = reader.Close()
		<-done
	}
}

func cliResultSeeds() []struct {
	body []byte
	ping bool
} {
	oversized := append([]byte(`{"state":"connected","controllerConnected":true,"nodeID":"`), bytes.Repeat([]byte("a"), localclient.MaxResponseBytes)...)
	oversized = append(oversized, `","networkID":"net-A","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[]}`...)
	return []struct {
		body []byte
		ping bool
	}{
		{[]byte(`{"state":"down"}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":1796428700}]}`), false},
		{[]byte(`{"state":"disabled","controllerConnected":false,"nodeID":"node-A","networkID":"net-A","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`), false},
		{[]byte(`{"state":"abandoning","abandoning":true,"controllerConnected":false,"nodeID":"","networkID":"","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[]}`), false},
		// Control characters, Unicode format characters (AB-21), and synthetic secrets.
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"node-\u202eb","networkID":"\u2066net\u2069","addresses":["100.64.0.2/32\u200e\u200f\u200b\u061c\ufeff\u00ad"],"gateOpen":true,"leaseExpires":0,"peers":[{"nodeID":"\u202epeer\u001b[31m","addresses":["\u2066100.64.0.3/32\r\n"],"lastHandshake":0}]}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"` + syntheticPreauthForTest() + `","networkID":"` + syntheticSentinelForTest() + `","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[]}`), false},
		// Null elements inside addresses, peers, and nested peer addresses.
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":[null],"gateOpen":true,"leaseExpires":0,"peers":[]}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32",null],"gateOpen":true,"leaseExpires":0,"peers":[]}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[null]}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[{"nodeID":"node-B","addresses":[null],"lastHandshake":0}]}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[{"nodeID":"node-B","addresses":["100.64.0.3/32",null],"lastHandshake":0}]}`), false},
		// Strictness, missing fields, invalid UTF-8, and oversized input.
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"a","nodeID":"b","networkID":"n","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[]}`), false},
		{[]byte("{\"state\":\"connected\",\"controllerConnected\":true,\"nodeID\":\"\xff\",\"networkID\":\"n\",\"addresses\":[],\"gateOpen\":true,\"leaseExpires\":0,\"peers\":[]}"), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"\ud800","networkID":"n","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[]}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"n","networkID":"n","addresses":null,"gateOpen":true,"leaseExpires":0,"peers":[]}`), false},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"n","networkID":"n","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":null}`), false},
		{oversized, false},
		// Ping responses.
		{[]byte(`{"transmitted":4,"received":3,"rttMinMs":1.25,"rttAvgMs":2.5,"rttMaxMs":4.75}`), true},
		{[]byte(`{"transmitted":4,"received":0,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0}`), true},
		{[]byte(`{"transmitted":5,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`), true},
		{[]byte(`{"transmitted":2,"received":3,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`), true},
		{[]byte(`{"transmitted":1,"received":0,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1}`), true},
		{[]byte(`{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1,"extra":true}`), true},
		{[]byte(`{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1,"path":"relay"}`), true},
		{[]byte(`{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1,"path":null}`), true},
		{[]byte(`{"state":"connected","controllerConnected":true,"nodeID":"n","networkID":"n","addresses":[],"gateOpen":true,"leaseExpires":0,"peers":[{"nodeID":"p","addresses":[],"lastHandshake":0,"path":"mixed"}]}`), false},
	}
}

func confirmedStatusResult(b []byte) bool {
	var wire statusWire
	if strictjson.Check(b) != nil || localclient.Decode(b, &wire) != nil {
		return false
	}
	if wire.State == nil || wire.ControllerConnected == nil || wire.NodeID == nil || wire.NetworkID == nil || wire.Addresses == nil || wire.GateOpen == nil || wire.LeaseExpires == nil || wire.Peers == nil || !validState(*wire.State) {
		return false
	}
	for _, peer := range *wire.Peers {
		if peer == nil {
			return false
		}
		if _, ok := decodeOptionalPath(peer.Path, false); !ok {
			return false
		}
	}
	return !containsNullListElement(b)
}

func confirmedPingResult(b []byte, count int) bool {
	var wire pingWire
	if strictjson.Check(b) != nil || localclient.Decode(b, &wire) != nil {
		return false
	}
	if wire.Transmitted == nil || wire.Received == nil || wire.RTTMinMs == nil || wire.RTTAvgMs == nil || wire.RTTMaxMs == nil {
		return false
	}
	path, ok := decodeOptionalPath(wire.Path, true)
	if !ok {
		return false
	}
	p := pingResult{Transmitted: *wire.Transmitted, Received: *wire.Received, RTTMinMs: *wire.RTTMinMs, RTTAvgMs: *wire.RTTAvgMs, RTTMaxMs: *wire.RTTMaxMs, Path: path}
	return p.Transmitted >= 1 && int64(p.Transmitted) <= int64(count) && p.Received <= p.Transmitted && p.RTTMinMs >= 0 && p.RTTAvgMs >= p.RTTMinMs && p.RTTMaxMs >= p.RTTAvgMs && (p.Received != 0 || (p.RTTMinMs == 0 && p.RTTAvgMs == 0 && p.RTTMaxMs == 0))
}

func FuzzCLIResult(f *testing.F) {
	for _, seed := range cliResultSeeds() {
		f.Add(seed.body, seed.ping)
	}
	f.Fuzz(func(t *testing.T, b []byte, ping bool) {
		// Allow mutations just past MaxResponseBytes to test rejection while bounding fuzz work.
		if len(b) > localclient.MaxResponseBytes+(64<<10) {
			return
		}
		preauth := syntheticPreauthForTest()
		sentinel := syntheticSentinelForTest()
		method := "status"
		baseArgs := []string{"status"}
		wantValid := confirmedStatusResult(b)
		if ping {
			method = "ping"
			baseArgs = []string{"ping", "node-B"}
			wantValid = confirmedPingResult(b, 4)
		}
		for _, machine := range []bool{false, true} {
			args := append([]string{}, baseArgs...)
			if machine {
				args = append(args, "--json")
			}
			var out, errout bytes.Buffer
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return b, nil }),
			}
			code := r.Run(context.Background(), args)
			stdout, stderr := out.String(), errout.String()
			if len(stderr) > 256 {
				t.Fatalf("%s json=%t stderr exceeded bound: %d bytes", method, machine, len(stderr))
			}
			if strings.Contains(stdout, preauth) || strings.Contains(stderr, preauth) {
				t.Fatalf("%s json=%t leaked synthetic pre-auth key", method, machine)
			}
			if strings.Contains(stdout, sentinel) || strings.Contains(stderr, sentinel) {
				t.Fatalf("%s json=%t leaked synthetic secret sentinel", method, machine)
			}
			if !wantValid && code != 1 {
				t.Fatalf("%s json=%t accepted invalid input with exit=%d stdout=%q", method, machine, code, stdout)
			}
			if code == 1 {
				if stdout != "" || stderr == "" {
					t.Fatalf("%s json=%t failure violated contract: stdoutLen=%d stderr=%q", method, machine, len(stdout), stderr)
				}
				continue
			}
			if (ping && code != 0 && code != 6) || (!ping && code != 0 && code != 5) {
				t.Fatalf("%s json=%t unexpected exit code=%d", method, machine, code)
			}
			if stderr != "" {
				t.Fatalf("%s json=%t success wrote stderr: %q", method, machine, stderr)
			}
			if machine {
				if len(stdout) > 18*localclient.MaxResponseBytes {
					t.Fatalf("%s json output exceeded bound: %d bytes", method, len(stdout))
				}
				dec := json.NewDecoder(strings.NewReader(stdout))
				dec.UseNumber()
				var doc any
				if err := dec.Decode(&doc); err != nil {
					t.Fatalf("%s json output is not valid JSON: %v", method, err)
				}
				var extra any
				if err := dec.Decode(&extra); err != io.EOF {
					t.Fatalf("%s json output has trailing token after first document", method)
				}
				checkNoControlInJSON(t, method, doc)
				continue
			}
			if len(stdout) > localclient.MaxResponseBytes {
				t.Fatalf("%s human output exceeded bound: %d bytes", method, len(stdout))
			}
			for _, r := range stdout {
				if r != '\n' && isUnsafeTerminalRune(r) {
					t.Fatalf("%s human output contains unsafe rune U+%04X", method, r)
				}
			}
		}
	})
}

func FuzzCLISecretInput(f *testing.F) {
	f.Add([]byte("zhpa_"+strings.Repeat("A", 43)+"\n"), true)
	f.Fuzz(func(t *testing.T, b []byte, line bool) { key, _ := readSecret(bytes.NewReader(b), line); clear(key) })
}

func TestContradictoryDaemonResultFails(t *testing.T) {
	for _, tc := range []struct {
		args []string
		body string
	}{
		{[]string{"down"}, `{"state":"connected"}`},
		{[]string{"up"}, `{"state":"down"}`},
		{[]string{"ping", "B"}, `{"transmitted":1,"received":2,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0}`},
	} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(tc.body), nil
		})}
		if r.Run(context.Background(), tc.args) != 1 || out.Len() != 0 {
			t.Fatal("contradictory response reported success")
		}
	}
}

func FuzzCommandParsing(f *testing.F) {
	f.Add("ping\x00node-B\x00--count\x004")
	f.Add("--preauth-key=" + "SYNTHETIC_SECRET_value")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 65536 {
			return
		}
		_, _ = parseCommand(strings.Split(s, "\x00"))
	})
}
