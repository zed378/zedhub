package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/strictjson"
)

func syntheticPreauthForTest() string {
	return "zh" + "pa_" + strings.Repeat("A", 43)
}

func syntheticSentinelForTest() string {
	return "SYNTHETIC_" + "SECRET_fuzz"
}

func operationResultSeeds() [][]byte {
	oversized := append([]byte(`{"state":"connected","nodeID":"`), bytes.Repeat([]byte("a"), localclient.MaxResponseBytes)...)
	oversized = append(oversized, `"}`...)
	return [][]byte{
		// Valid minimal and full ADR-099 projections.
		[]byte(`{"state":"connected"}`),
		[]byte(`{"state":"offline-lease"}`),
		[]byte(`{"state":"down"}`),
		[]byte(`{"state":"connected","nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"controllerConnected":true,"gateOpen":true,"leaseExpires":1796428800,"peers":[{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":1796428700}]}`),
		[]byte(`{"state":"down","nodeID":"","networkID":"","addresses":[],"controllerConnected":false,"gateOpen":false,"leaseExpires":0,"peers":[]}`),
		// Lifecycle inactive states (exit 5 for up, exit 1 for down).
		[]byte(`{"state":"disabled"}`),
		[]byte(`{"state":"expired"}`),
		[]byte(`{"state":"removed"}`),
		// Valid states that do not confirm activation or shutdown.
		[]byte(`{"state":"connecting"}`),
		[]byte(`{"state":"gate-closed"}`),
		[]byte(`{"state":"abandoning"}`),
		[]byte(`{"state":"unknown"}`),
		[]byte(`{"state":""}`),
		// Unknown, duplicate, and wrong-case fields.
		[]byte(`{"state":"connected","extra":1}`),
		[]byte(`{"state":"down","__proto__":{}}`),
		[]byte(`{"state":"invalid","state":"connected"}`),
		[]byte(`{"state":"connected","state":"invalid"}`),
		[]byte(`{"state":"down","state":"connected"}`),
		[]byte(`{"state":"connected","nodeID":"a","nodeID":"b"}`),
		[]byte(`{"state":"connected","peers":[{"nodeID":"p","nodeID":"q"}]}`),
		[]byte(`{"state":"invalid","STATE":"connected"}`),
		[]byte(`{"STATE":"connected"}`),
		[]byte(`{"state":"down","STATE":"down"}`),
		// Wrong types, null, and malformed JSON structure.
		[]byte(`{"state":123}`),
		[]byte(`{"state":true}`),
		[]byte(`{"state":null}`),
		[]byte(`{"state":"connected","addresses":"100.64.0.2/32"}`),
		[]byte(`{"state":"connected","controllerConnected":"yes"}`),
		[]byte(`{"state":"connected","gateOpen":1}`),
		[]byte(`{"state":"connected","leaseExpires":"soon"}`),
		[]byte(`{"state":"connected","leaseExpires":1.5}`),
		[]byte(`{"state":"connected","peers":[123]}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`""`),
		[]byte(`123`),
		[]byte(`true`),
		[]byte(`{}`),
		[]byte(``),
		[]byte(`{"state":"connected"}{}`),
		[]byte(`{"state":"connected"`),
		[]byte(` {"state":"connected"}`),
		[]byte(`{"state":"connected","addresses":[null]}`),
		[]byte(`{"state":"connected","peers":[null]}`),
		// Huge and boundary numbers.
		[]byte(`{"state":"connected","leaseExpires":` + strconv.FormatInt(math.MaxInt64, 10) + `}`),
		[]byte(`{"state":"connected","leaseExpires":` + strconv.FormatInt(math.MinInt64, 10) + `}`),
		[]byte(`{"state":"connected","leaseExpires":1e30}`),
		[]byte(`{"state":"connected","leaseExpires":1e309}`),
		[]byte(`{"state":"connected","leaseExpires":-99999999999999999999999}`),
		[]byte(`{"state":"connected","peers":[{"nodeID":"p","addresses":[],"lastHandshake":` + strconv.FormatInt(math.MaxInt64, 10) + `}]}`),
		// Invalid UTF-8 and unpaired UTF-16 surrogates.
		[]byte("{\"state\":\"connected\",\"nodeID\":\"\xff\"}"),
		[]byte("{\"state\":\"connected\",\"nodeID\":\"\xc0\xaf\"}"),
		[]byte("{\"state\":\"connected\",\"nodeID\":\"\xe2\x82\"}"),
		[]byte(`{"state":"connected","nodeID":"\ud800"}`),
		[]byte(`{"state":"connected","nodeID":"\udc00"}`),
		[]byte(`{"state":"connected","\ud800":"x"}`),
		// Control characters, Unicode format characters (AB-21), terminal escapes, and synthetic secrets.
		[]byte(`{"state":"connected","nodeID":"a\u0000b\u0007c\u0008d"}`),
		[]byte(`{"state":"connected","nodeID":"\u001b[31mred\u001b[0m"}`),
		[]byte(`{"state":"connected","nodeID":"\u001b]0;title\u0007"}`),
		[]byte("{\"state\":\"connected\",\"nodeID\":\"del\x7f\"}"),
		[]byte(`{"state":"connected","networkID":"nel\u0085csi\u009b31m"}`),
		[]byte(`{"state":"connected","nodeID":"a\r\nOverlay is up"}`),
		[]byte(`{"state":"connected","nodeID":"node-\u202eb","networkID":"\u2066net\u2069"}`),
		[]byte(`{"state":"connected","addresses":["100.64.0.2/32\u200e\u200f\u200b\u061c\ufeff\u00ad"]}`),
		[]byte(`{"state":"connected","peers":[{"nodeID":"\u202epeer\u2066","addresses":["\u2069100.64.0.3/32"],"lastHandshake":1}]}`),
		[]byte(`{"state":"down","nodeID":"\u202e","networkID":"\u2066","addresses":["\u200b"],"peers":[{"nodeID":"\u2069","addresses":["\ufeff"],"lastHandshake":0}]}`),
		[]byte(`{"state":"connected","nodeID":"` + syntheticPreauthForTest() + `","networkID":"` + syntheticSentinelForTest() + `"}`),
		[]byte(`{"state":"connected","addresses":["100.64.0.2/32",null]}`),
		[]byte(`{"state":"down","addresses":[null]}`),
		[]byte(`{"state":"down","peers":[null]}`),
		[]byte(`{"state":"connected","peers":[{"nodeID":"p","addresses":[null],"lastHandshake":0}]}`),
		[]byte(`{"state":"down","peers":[{"nodeID":"p","addresses":[null],"lastHandshake":0}]}`),
		[]byte(`{"state":"connected","peers":[{"nodeID":"p","addresses":["100.64.0.3/32",null],"lastHandshake":0}]}`),
		[]byte(`{"state":"connected","peers":[{"nodeID":"p","addresses":[],"lastHandshake":0},null]}`),
		// Oversized input (> localclient.MaxResponseBytes).
		oversized,
	}
}

func runOperation(method string, machine bool, body []byte) (int, string, string) {
	var out, errout bytes.Buffer
	r := Runner{
		Stdout: &out,
		Stderr: &errout,
		Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(body), nil
		}),
	}
	args := []string{method}
	if machine {
		args = append(args, "--json")
	}
	code := r.Run(context.Background(), args)
	return code, out.String(), errout.String()
}

func checkOperationProperties(t *testing.T, method string, body []byte) {
	t.Helper()
	// Allow seeds and mutations just past MaxResponseBytes to verify rejection;
	// skip arbitrarily huge buffers so fuzz throughput stays bounded.
	if len(body) > localclient.MaxResponseBytes+(64<<10) {
		return
	}

	preauth := syntheticPreauthForTest()
	sentinel := syntheticSentinelForTest()
	wantValid := confirmedOperation(method, body)

	for _, machine := range []bool{false, true} {
		code, stdout, stderr := runOperation(method, machine, body)

		if len(stderr) > 256 {
			t.Fatalf("%s json=%t stderr exceeded bound: %d bytes", method, machine, len(stderr))
		}
		if strings.Contains(stdout, preauth) || strings.Contains(stderr, preauth) {
			t.Fatalf("%s json=%t leaked synthetic pre-auth key", method, machine)
		}
		if strings.Contains(stdout, sentinel) || strings.Contains(stderr, sentinel) {
			t.Fatalf("%s json=%t leaked synthetic secret sentinel", method, machine)
		}

		// Malformed or unconfirmed responses must never report success (exit 0)
		// or inactive lifecycle exit (5).
		if !wantValid && (code == 0 || code == 5) {
			t.Fatalf("%s json=%t accepted malformed input with exit=%d stdout=%q", method, machine, code, stdout)
		}

		if code != 0 && code != 5 {
			if code != 1 || stdout != "" || stderr == "" {
				t.Fatalf("%s json=%t failure violated contract: code=%d stdoutLen=%d stderr=%q", method, machine, code, len(stdout), stderr)
			}
			continue
		}

		if stderr != "" {
			t.Fatalf("%s json=%t success wrote stderr: %q", method, machine, stderr)
		}

		if machine {
			// A 1 MiB input of empty peer objects can expand ~17x in json.Marshal.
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
			// Every string value must be free of control and Unicode format characters (AB-21).
			checkNoControlInJSON(t, method, doc)
			continue
		}

		if len(stdout) > localclient.MaxResponseBytes {
			t.Fatalf("%s human output exceeded bound: %d bytes", method, len(stdout))
		}
		// Human output uses '\n' only as its own line terminator.
		for _, r := range stdout {
			if r != '\n' && isUnsafeTerminalRune(r) {
				t.Fatalf("%s human output contains unsafe rune U+%04X", method, r)
			}
		}
	}
}

func isUnsafeTerminalRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

func checkNoControlInJSON(t *testing.T, method string, v any) {
	t.Helper()
	switch x := v.(type) {
	case string:
		for _, r := range x {
			if isUnsafeTerminalRune(r) {
				t.Fatalf("%s json output string contains unsafe rune U+%04X", method, r)
			}
		}
	case []any:
		for _, item := range x {
			checkNoControlInJSON(t, method, item)
		}
	case map[string]any:
		for k, item := range x {
			for _, r := range k {
				if isUnsafeTerminalRune(r) {
					t.Fatalf("%s json output key contains unsafe rune U+%04X", method, r)
				}
			}
			checkNoControlInJSON(t, method, item)
		}
	}
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func hasNullElement(elems []json.RawMessage) bool {
	for _, elem := range elems {
		if isJSONNull(elem) {
			return true
		}
	}
	return false
}

// containsNullListElement is an independent oracle for refusing null elements
// inside addresses, peers, and nested peer addresses.
func containsNullListElement(b []byte) bool {
	var probe struct {
		Addresses []json.RawMessage `json:"addresses"`
		Peers     []json.RawMessage `json:"peers"`
	}
	if json.Unmarshal(b, &probe) != nil {
		return false
	}
	if hasNullElement(probe.Addresses) || hasNullElement(probe.Peers) {
		return true
	}
	for _, rawPeer := range probe.Peers {
		var peer struct {
			Addresses []json.RawMessage `json:"addresses"`
		}
		if json.Unmarshal(rawPeer, &peer) != nil {
			continue
		}
		if hasNullElement(peer.Addresses) {
			return true
		}
	}
	return false
}

// confirmedOperation reports whether a response may produce a success or an
// inactive-lifecycle exit code at all.
func confirmedOperation(method string, b []byte) bool {
	var s operationResult
	if strictjson.Check(b) != nil || localclient.Decode(b, &s) != nil || containsNullListElement(b) {
		return false
	}
	switch s.State {
	case "down":
		return method == "down"
	case "connected", "offline-lease", "disabled", "expired", "removed":
		return method == "up"
	}
	return false
}

func TestOperationResultStrictnessAndPrecision(t *testing.T) {
	t.Run("rejects duplicate case-folded and invalid UTF-8 inputs", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			method string
			body   []byte
		}{
			{"duplicate-state", "up", []byte(`{"state":"invalid","state":"connected"}`)},
			{"duplicate-state-down", "down", []byte(`{"state":"connected","state":"down"}`)},
			{"case-folded-duplicate", "up", []byte(`{"state":"invalid","STATE":"connected"}`)},
			{"invalid-utf8", "up", []byte("{\"state\":\"connected\",\"nodeID\":\"\xff\"}")},
			{"unpaired-surrogate", "up", []byte(`{"state":"connected","nodeID":"\ud800"}`)},
			{"duplicate-peer-key", "up", []byte(`{"state":"connected","peers":[{"nodeID":"a","nodeID":"b"}]}`)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, _ := runOperation(tc.method, false, tc.body)
				if code == 0 || code == 5 {
					t.Fatalf("accepted malformed %s input: code=%d stdout=%q", tc.name, code, stdout)
				}
			})
		}
	})

	t.Run("preserves int64 precision in json output", func(t *testing.T) {
		maxStr := strconv.FormatInt(math.MaxInt64, 10)
		minStr := strconv.FormatInt(math.MinInt64, 10)
		body := []byte(`{"state":"connected","leaseExpires":` + maxStr + `,"peers":[{"nodeID":"p","addresses":[],"lastHandshake":` + minStr + `}]}`)
		code, stdout, stderr := runOperation("up", true, body)
		if code != 0 || stderr != "" {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stdout, `"leaseExpires":`+maxStr) || !strings.Contains(stdout, `"lastHandshake":`+minStr) {
			t.Fatalf("int64 precision lost in json output: %s", stdout)
		}
	})
}

func FuzzUpOperationResult(f *testing.F) {
	for _, seed := range operationResultSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		checkOperationProperties(t, "up", b)
	})
}

func FuzzDownOperationResult(f *testing.F) {
	for _, seed := range operationResultSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		checkOperationProperties(t, "down", b)
	})
}
