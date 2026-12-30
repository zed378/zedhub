package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/cli/localclient"
)

func TestMetricsCommandTextAndJSON(t *testing.T) {
	for _, text := range []string{"", "# HELP test printable \\\"\nmetric{reason=\"none\"} 0\n", "metric 1", strings.Repeat("x", 64<<10)} {
		for _, asJSON := range []bool{false, true} {
			var out, errout bytes.Buffer
			r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(_ context.Context, _ string, method string, payload any) (json.RawMessage, error) {
				p, err := json.Marshal(payload)
				if method != "metrics" || err != nil || string(p) != "{}" {
					t.Fatal("wrong metrics method or payload")
				}
				return json.Marshal(struct {
					Text string `json:"text"`
				}{text})
			})}
			args := []string{"metrics"}
			if asJSON {
				args = append(args, "--json")
			}
			if code := r.Run(t.Context(), args); code != 0 || errout.Len() != 0 {
				t.Fatalf("metrics code = %d", code)
			}
			if asJSON {
				var got struct {
					Text *string `json:"text"`
				}
				if localclient.Decode(out.Bytes(), &got) != nil || got.Text == nil || *got.Text != text {
					t.Fatal("JSON changed metrics text")
				}
			} else if out.String() != text {
				t.Fatal("plain output changed metrics text")
			}
		}
	}
}

func TestMetricsRejectsUnsafeDaemonText(t *testing.T) {
	bad := []json.RawMessage{[]byte(`{}`), []byte(`null`), []byte(`{"text":null}`), []byte(`{"text":1}`), []byte(`{"text":"x","extra":1}`), []byte(`{"text":"x","text":"y"}`), []byte(`{"text":"\ud800"}`), []byte("{\"text\":\"\xff\"}")}
	for _, text := range []string{strings.Repeat("x", (64<<10)+1), "\x1b[2J", "\r", "\t", "\x00", "\x7f", "\u0085", "é", "\u202e"} {
		wire, err := json.Marshal(map[string]string{"text": text})
		if err != nil {
			t.Fatal(err)
		}
		bad = append(bad, wire)
	}
	for i, wire := range bad {
		for _, asJSON := range []bool{false, true} {
			var out, errout bytes.Buffer
			r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return wire, nil })}
			args := []string{"metrics"}
			if asJSON {
				args = append(args, "--json")
			}
			if code := r.Run(t.Context(), args); code != 1 || out.Len() != 0 || errout.String() != "zedhub metrics: invalid daemon metrics response\n" {
				t.Fatalf("unsafe response case %d not rejected safely (code %d)", i, code)
			}
		}
	}
}

func TestMetricsTextByteAllowlist(t *testing.T) {
	for n := range 256 {
		b := byte(n)
		want := b == '\n' || b >= 0x20 && b <= 0x7e
		if validMetricsText(string([]byte{b})) != want {
			t.Fatalf("wrong acceptance for byte %d", n)
		}
	}
}

func TestMetricsFlagsUsageAndKnownErrors(t *testing.T) {
	if !strings.Contains(usage, "metrics") {
		t.Fatal("metrics absent from usage")
	}
	for _, args := range [][]string{{"metrics", "extra"}, {"metrics", "--count", "1"}, {"metrics", "--ipv4"}, {"metrics", "--controller", "marked"}} {
		if _, err := parseCommand(args); err == nil {
			t.Fatal("metrics accepted command options or arguments")
		}
	}
	for _, tc := range []struct {
		err     error
		code    int
		message string
	}{
		{syscall.ENOENT, 4, "zedhubd is not reachable at the local agent socket (is zedhubd running?)"},
		{syscall.ECONNREFUSED, 4, "zedhubd is not reachable at the local agent socket (is zedhubd running?)"},
		{&localclient.RemoteError{Code: "INVALID_ARGUMENT"}, 2, "daemon rejected an invalid or unsupported operation"},
		{&localclient.RemoteError{Code: "UNIMPLEMENTED"}, 2, "daemon rejected an invalid or unsupported operation"},
		{&localclient.RemoteError{Code: "PERMISSION_DENIED"}, 3, permissionText},
	} {
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return nil, tc.err })}
		if code := r.Run(t.Context(), []string{"metrics"}); code != tc.code || out.Len() != 0 || errout.String() != "zedhub metrics: "+tc.message+"\n" {
			t.Fatalf("known metrics failure changed (code %d)", code)
		}
	}
}

func TestMetricsGlobalOptions(t *testing.T) {
	for _, args := range [][]string{{"--socket", "marked-local-socket", "--timeout", "3s", "--json", "metrics"}, {"metrics", "--socket", "marked-local-socket", "--timeout", "3s", "--json"}} {
		c, err := parseCommand(args)
		if err != nil || c.method != "metrics" || !c.json || c.socket != "marked-local-socket" || c.timeout.String() != "3s" {
			t.Fatal("metrics rejected global options")
		}
	}
}

func FuzzMetricsOutputSafety(f *testing.F) {
	for _, seed := range []string{`{"text":"metric 0\n"}`, `{"text":"\u001b[2J"}`, `{"text":null}`, `{"text":"x","text":"y"}`, `{"text":"\ud800"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > localclient.MaxResponseBytes {
			return
		}
		var out bytes.Buffer
		r := Runner{Stdout: &out, Stderr: io.Discard}
		if r.render(command{method: "metrics"}, data) == 0 {
			if !validMetricsText(out.String()) {
				t.Fatal("metrics printed unsafe text")
			}
		} else if out.Len() != 0 {
			t.Fatal("metrics printed part of an invalid response")
		}
	})
}
