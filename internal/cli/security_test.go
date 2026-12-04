package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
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

func FuzzCLIResult(f *testing.F) {
	f.Add([]byte(`{"state":"down"}`), false)
	f.Fuzz(func(t *testing.T, b []byte, ping bool) {
		if len(b) > 1<<20 {
			return
		}
		r := Runner{Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return b, nil })}
		args := []string{"status", "--json"}
		if ping {
			args = []string{"ping", "node-B", "--json"}
		}
		_ = r.Run(context.Background(), args)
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
