package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	testRelayA = "11111111-aaaa-4bbb-8ccc-111111111111"
	testRelayB = "22222222-dddd-4eee-8fff-222222222222"
)

func validNetcheckJSON() string {
	return `{"controllerConnected":true,"udp":"reachable","ipv4":{"mapping":"endpoint-independent","address":"198.51.100.7:41641"},"ipv6":{"mapping":"indeterminate","address":""},"homeRelay":"` + testRelayA + `","homeRelayState":"connected","relays":[{"relayID":"` + testRelayA + `","home":true,"answered":true,"latencyMs":12.3},{"relayID":"` + testRelayB + `","home":false,"answered":false,"latencyMs":0}],"portMapping":{"active":true,"protocol":"pcp","address":"198.51.100.7:41641"}}`
}

func makeNetcheckMap() map[string]any {
	return map[string]any{
		"controllerConnected": true,
		"udp":                 "reachable",
		"ipv4": map[string]any{
			"mapping": "endpoint-independent",
			"address": "198.51.100.7:41641",
		},
		"ipv6": map[string]any{
			"mapping": "indeterminate",
			"address": "",
		},
		"homeRelay":      testRelayA,
		"homeRelayState": "connected",
		"relays": []any{
			map[string]any{"relayID": testRelayA, "home": true, "answered": true, "latencyMs": 12.3},
			map[string]any{"relayID": testRelayB, "home": false, "answered": false, "latencyMs": 0},
		},
		"portMapping": map[string]any{
			"active":   true,
			"protocol": "pcp",
			"address":  "198.51.100.7:41641",
		},
	}
}

func mustMarshalNetcheck(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNetcheckCommandFlagsAndUsage(t *testing.T) {
	var helpOut, helpErr bytes.Buffer
	helpRunner := Runner{Stdout: &helpOut, Stderr: &helpErr}
	if code := helpRunner.Run(context.Background(), []string{"--help"}); code != 0 {
		t.Fatalf("--help code=%d stderr=%s", code, helpErr.String())
	}
	if !strings.Contains(helpOut.String(), "netcheck") {
		t.Fatalf("usage missing netcheck: %q", helpOut.String())
	}

	c, err := parseCommand([]string{"netcheck"})
	if err != nil || c.method != "netcheck" || c.timeout != 10*time.Second {
		t.Fatalf("parse netcheck: %+v err=%v", c, err)
	}

	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"netcheck"}, 0, "netcheck"},
		{[]string{"--socket", "/tmp/zh.sock", "--timeout", "5s", "--json", "netcheck"}, 0, "netcheck"},
		{[]string{"netcheck", "extra"}, 2, ""},
		{[]string{"netcheck", "--count", "1"}, 2, ""},
		{[]string{"netcheck", "--ipv4"}, 2, ""},
		{[]string{"netcheck", "--timeout", "0s"}, 2, ""},
		{[]string{"netcheck", "--timeout", "61s"}, 2, ""},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var out, errout bytes.Buffer
			gotMethod := ""
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(_ context.Context, _ string, method string, payload any) (json.RawMessage, error) {
					gotMethod = method
					b, err := json.Marshal(payload)
					if err != nil || string(b) != "{}" {
						t.Fatalf("netcheck payload=%s err=%v, want {}", b, err)
					}
					return json.RawMessage(validNetcheckJSON()), nil
				}),
			}
			if got := r.Run(context.Background(), tc.args); got != tc.code {
				t.Fatalf("code=%d want=%d stderr=%s", got, tc.code, errout.String())
			}
			if gotMethod != tc.want {
				t.Fatalf("method=%q want=%q", gotMethod, tc.want)
			}
		})
	}
}

func TestNetcheckExitCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"permission-denied", &localclient.RemoteError{Code: "PERMISSION_DENIED"}, 3},
		{"not-connected", &localclient.RemoteError{Code: "NOT_CONNECTED"}, 4},
		{"busy", &localclient.RemoteError{Code: "BUSY"}, 8},
		{"timeout", &localclient.RemoteError{Code: "TIMEOUT"}, 7},
		{"invalid-argument", &localclient.RemoteError{Code: "INVALID_ARGUMENT"}, 2},
		{"protocol", localclient.ErrProtocol, 1},
		{"enoent", syscall.ENOENT, 4},
		{"canceled", context.Canceled, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errout bytes.Buffer
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) { return nil, tc.err }),
			}
			if got := r.Run(context.Background(), []string{"netcheck"}); got != tc.code {
				t.Fatalf("code=%d want=%d stderr=%s", got, tc.code, errout.String())
			}
			if out.Len() != 0 {
				t.Fatalf("unexpected stdout=%q", out.String())
			}
		})
	}

	for _, udp := range []string{"reachable", "unreachable", "unknown"} {
		t.Run("udp-"+udp, func(t *testing.T) {
			m := makeNetcheckMap()
			m["udp"] = udp
			var out, errout bytes.Buffer
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return mustMarshalNetcheck(t, m), nil
				}),
			}
			if got := r.Run(context.Background(), []string{"netcheck"}); got != 0 {
				t.Fatalf("udp=%s code=%d stderr=%s", udp, got, errout.String())
			}
		})
	}
}

func TestNetcheckTextOutputAndJSON(t *testing.T) {
	t.Run("spec17-text", func(t *testing.T) {
		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return json.RawMessage(validNetcheckJSON()), nil
			}),
		}
		if code := r.Run(context.Background(), []string{"netcheck"}); code != 0 || errout.Len() != 0 {
			t.Fatalf("code=%d stderr=%q", code, errout.String())
		}
		want := "UDP: reachable\n" +
			"IPv4: 198.51.100.7:41641 (mapping: endpoint-independent)\n" +
			"IPv6: no address (mapping: indeterminate)\n" +
			"Home relay: " + testRelayA + " (connected)\n" +
			"Relays (2):\n" +
			"  " + testRelayA + ": 12.3 ms (home)\n" +
			"  " + testRelayB + ": no answer over UDP\n" +
			"Port mapping: pcp, 198.51.100.7:41641\n" +
			"Controller: connected\n" +
			"These are observations of one check. They do not show which inbound packets the NAT lets through.\n"
		if out.String() != want {
			t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
		}
	})

	t.Run("variants-text", func(t *testing.T) {
		m := makeNetcheckMap()
		m["controllerConnected"] = false
		m["udp"] = "unreachable"
		m["ipv4"] = map[string]any{"mapping": "port-dependent", "address": ""}
		m["ipv6"] = map[string]any{"mapping": "address-dependent", "address": "[2001:db8::1]:41641"}
		m["homeRelay"] = ""
		m["homeRelayState"] = "none"
		m["relays"] = []any{
			map[string]any{"relayID": testRelayA, "home": true, "answered": true, "latencyMs": 0},
			map[string]any{"relayID": testRelayB, "home": false, "answered": true, "latencyMs": 0},
		}
		m["portMapping"] = map[string]any{"active": false, "protocol": "none", "address": ""}

		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return mustMarshalNetcheck(t, m), nil
			}),
		}
		if code := r.Run(context.Background(), []string{"netcheck"}); code != 0 || errout.Len() != 0 {
			t.Fatalf("code=%d stderr=%q", code, errout.String())
		}
		want := "UDP: unreachable\n" +
			"IPv4: no address (mapping: port-dependent)\n" +
			"IPv6: [2001:db8::1]:41641 (mapping: address-dependent)\n" +
			"Home relay: none\n" +
			"Relays (2):\n" +
			"  " + testRelayA + ": answered, time not measured (home)\n" +
			"  " + testRelayB + ": answered, time not measured\n" +
			"Port mapping: none\n" +
			"Controller: disconnected\n" +
			"These are observations of one check. They do not show which inbound packets the NAT lets through.\n"
		if out.String() != want {
			t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
		}
	})

	t.Run("ipv6-portmap-and-empty-relays", func(t *testing.T) {
		m := makeNetcheckMap()
		m["udp"] = "unknown"
		m["homeRelay"] = ""
		m["homeRelayState"] = "none"
		m["relays"] = []any{}
		m["portMapping"] = map[string]any{"active": true, "protocol": "nat_pmp", "address": "[2001:db8::2]:41641"}

		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return mustMarshalNetcheck(t, m), nil
			}),
		}
		if code := r.Run(context.Background(), []string{"netcheck"}); code != 0 || errout.Len() != 0 {
			t.Fatalf("code=%d stderr=%q", code, errout.String())
		}
		if !strings.Contains(out.String(), "Relays (0):\n") || !strings.Contains(out.String(), "Port mapping: nat_pmp, [2001:db8::2]:41641\n") {
			t.Fatalf("unexpected output:\n%s", out.String())
		}
	})

	t.Run("upnp-active-empty-address", func(t *testing.T) {
		m := makeNetcheckMap()
		m["portMapping"] = map[string]any{"active": true, "protocol": "upnp", "address": ""}
		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return mustMarshalNetcheck(t, m), nil
			}),
		}
		if code := r.Run(context.Background(), []string{"netcheck"}); code != 0 || errout.Len() != 0 {
			t.Fatalf("code=%d stderr=%q", code, errout.String())
		}
		if !strings.Contains(out.String(), "Port mapping: upnp\n") {
			t.Fatalf("unexpected output:\n%s", out.String())
		}
	})

	t.Run("json-output", func(t *testing.T) {
		var out, errout bytes.Buffer
		r := Runner{
			Stdout: &out,
			Stderr: &errout,
			Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
				return json.RawMessage(validNetcheckJSON()), nil
			}),
		}
		if code := r.Run(context.Background(), []string{"netcheck", "--json"}); code != 0 || errout.Len() != 0 {
			t.Fatalf("code=%d stderr=%q", code, errout.String())
		}
		var gotJSON, wantJSON any
		if json.Unmarshal(out.Bytes(), &gotJSON) != nil || json.Unmarshal([]byte(validNetcheckJSON()), &wantJSON) != nil || !reflect.DeepEqual(gotJSON, wantJSON) {
			t.Fatalf("json=%s want=%s", out.String(), validNetcheckJSON())
		}
	})

	t.Run("result-formats-redacted", func(t *testing.T) {
		n := netcheckResult{
			IPv4:        netcheckFamily{Address: "198.51.100.7:41641"},
			HomeRelay:   testRelayA,
			PortMapping: netcheckPortMapping{Active: true, Protocol: "pcp", Address: "198.51.100.7:41641"},
		}
		if got := fmt.Sprintf("%+v", n); got != diag.Redacted {
			t.Fatalf("Format=%q want=%q", got, diag.Redacted)
		}
		if got := n.LogValue(); got.Kind() != slog.KindString || got.String() != diag.Redacted {
			t.Fatalf("LogValue=%v want=%q", got, diag.Redacted)
		}
	})
}

func TestNetcheckRejectsInvalidResponses(t *testing.T) {
	sixteenRelays := make([]any, 16)
	for i := range sixteenRelays {
		id := fmt.Sprintf("%08x-1111-4111-8111-111111111111", i+1)
		sixteenRelays[i] = map[string]any{"relayID": id, "home": i == 0, "answered": true, "latencyMs": 1.0}
	}
	seventeenRelays := append(slices.Clone(sixteenRelays), map[string]any{
		"relayID": "00000011-1111-4111-8111-111111111111", "home": false, "answered": false, "latencyMs": 0,
	})

	// Sanity check: 16 relays and latency 60000 are accepted.
	m16 := makeNetcheckMap()
	m16["relays"] = sixteenRelays
	m16["homeRelay"] = "00000001-1111-4111-8111-111111111111"
	m16["relays"].([]any)[0].(map[string]any)["latencyMs"] = 60000.0
	var okOut, okErr bytes.Buffer
	okR := Runner{Stdout: &okOut, Stderr: &okErr, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
		return mustMarshalNetcheck(t, m16), nil
	})}
	if code := okR.Run(context.Background(), []string{"netcheck"}); code != 0 {
		t.Fatalf("16 relays / 60000 ms rejected: code=%d stderr=%s", code, okErr.String())
	}

	mut := func(fn func(map[string]any)) string {
		m := makeNetcheckMap()
		fn(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	cases := []struct {
		name string
		body string
	}{
		{"null", "null"},
		{"array", "[]"},
		{"empty-object", "{}"},
		{"trailing-token", validNetcheckJSON() + "{}"},
		{"unknown-top-field", mut(func(m map[string]any) { m["extra"] = 1 })},
		{"unknown-family-field", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["extra"] = 1 })},
		{"unknown-relay-field", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["extra"] = 1 })},
		{"unknown-portmap-field", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["extra"] = 1 })},
		{"missing-controllerConnected", mut(func(m map[string]any) { delete(m, "controllerConnected") })},
		{"missing-udp", mut(func(m map[string]any) { delete(m, "udp") })},
		{"missing-ipv4", mut(func(m map[string]any) { delete(m, "ipv4") })},
		{"missing-ipv4-mapping", mut(func(m map[string]any) { delete(m["ipv4"].(map[string]any), "mapping") })},
		{"missing-ipv4-address", mut(func(m map[string]any) { delete(m["ipv4"].(map[string]any), "address") })},
		{"missing-ipv6", mut(func(m map[string]any) { delete(m, "ipv6") })},
		{"missing-homeRelay", mut(func(m map[string]any) { delete(m, "homeRelay") })},
		{"missing-homeRelayState", mut(func(m map[string]any) { delete(m, "homeRelayState") })},
		{"missing-relays", mut(func(m map[string]any) { delete(m, "relays") })},
		{"missing-relay-id", mut(func(m map[string]any) { delete(m["relays"].([]any)[0].(map[string]any), "relayID") })},
		{"missing-relay-home", mut(func(m map[string]any) { delete(m["relays"].([]any)[0].(map[string]any), "home") })},
		{"missing-relay-answered", mut(func(m map[string]any) { delete(m["relays"].([]any)[0].(map[string]any), "answered") })},
		{"missing-relay-latency", mut(func(m map[string]any) { delete(m["relays"].([]any)[0].(map[string]any), "latencyMs") })},
		{"missing-portmap", mut(func(m map[string]any) { delete(m, "portMapping") })},
		{"missing-portmap-active", mut(func(m map[string]any) { delete(m["portMapping"].(map[string]any), "active") })},
		{"missing-portmap-protocol", mut(func(m map[string]any) { delete(m["portMapping"].(map[string]any), "protocol") })},
		{"missing-portmap-address", mut(func(m map[string]any) { delete(m["portMapping"].(map[string]any), "address") })},
		{"null-controllerConnected", mut(func(m map[string]any) { m["controllerConnected"] = nil })},
		{"null-udp", mut(func(m map[string]any) { m["udp"] = nil })},
		{"null-ipv4", mut(func(m map[string]any) { m["ipv4"] = nil })},
		{"null-ipv4-mapping", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["mapping"] = nil })},
		{"null-ipv4-address", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = nil })},
		{"null-ipv6", mut(func(m map[string]any) { m["ipv6"] = nil })},
		{"null-homeRelay", mut(func(m map[string]any) { m["homeRelay"] = nil })},
		{"null-homeRelayState", mut(func(m map[string]any) { m["homeRelayState"] = nil })},
		{"null-relays", mut(func(m map[string]any) { m["relays"] = nil })},
		{"null-relay-elem", mut(func(m map[string]any) { m["relays"] = []any{nil} })},
		{"null-relay-id", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["relayID"] = nil })},
		{"null-relay-home", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["home"] = nil })},
		{"null-relay-answered", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["answered"] = nil })},
		{"null-relay-latency", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["latencyMs"] = nil })},
		{"null-portmap", mut(func(m map[string]any) { m["portMapping"] = nil })},
		{"null-portmap-active", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["active"] = nil })},
		{"null-portmap-protocol", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["protocol"] = nil })},
		{"null-portmap-address", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["address"] = nil })},
		{"bad-udp", mut(func(m map[string]any) { m["udp"] = "maybe" })},
		{"empty-udp", mut(func(m map[string]any) { m["udp"] = "" })},
		{"bad-homeRelayState", mut(func(m map[string]any) { m["homeRelayState"] = "up" })},
		{"homeRelayState-none-with-id", mut(func(m map[string]any) { m["homeRelayState"] = "none" })},
		{"homeRelayState-connected-empty-id", mut(func(m map[string]any) { m["homeRelay"] = ""; m["homeRelayState"] = "connected" })},
		{"homeRelayState-disconnected-empty-id", mut(func(m map[string]any) { m["homeRelay"] = ""; m["homeRelayState"] = "disconnected" })},
		{"homeRelay-non-uuid", mut(func(m map[string]any) { m["homeRelay"] = "relay-1" })},
		{"homeRelay-upper-uuid", mut(func(m map[string]any) { m["homeRelay"] = strings.ToUpper(testRelayA) })},
		{"bad-ipv4-mapping", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["mapping"] = "symmetric" })},
		{"bad-ipv6-mapping", mut(func(m map[string]any) { m["ipv6"].(map[string]any)["mapping"] = "cone" })},
		{"ipv4-addr-ipv6", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = "[2001:db8::1]:41641" })},
		{"ipv4-addr-4in6", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = "[::ffff:198.51.100.7]:41641" })},
		{"ipv4-addr-no-port", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = "198.51.100.7" })},
		{"ipv4-addr-port-zero", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = "198.51.100.7:0" })},
		{"ipv4-addr-unspecified", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = "0.0.0.0:41641" })},
		{"ipv4-addr-multicast", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = "224.0.0.1:41641" })},
		{"ipv4-addr-bidi", mut(func(m map[string]any) { m["ipv4"].(map[string]any)["address"] = "\u202e198.51.100.7:41641" })},
		{"ipv6-addr-ipv4", mut(func(m map[string]any) { m["ipv6"].(map[string]any)["address"] = "198.51.100.7:41641" })},
		{"ipv6-addr-noncanonical", mut(func(m map[string]any) { m["ipv6"].(map[string]any)["address"] = "[2001:0db8::0001]:41641" })},
		{"ipv6-addr-4in6", mut(func(m map[string]any) { m["ipv6"].(map[string]any)["address"] = "[::ffff:198.51.100.7]:41641" })},
		{"ipv6-addr-port-zero", mut(func(m map[string]any) { m["ipv6"].(map[string]any)["address"] = "[2001:db8::1]:0" })},
		{"ipv6-addr-unspecified", mut(func(m map[string]any) { m["ipv6"].(map[string]any)["address"] = "[::]:41641" })},
		{"ipv6-addr-ctrl", mut(func(m map[string]any) { m["ipv6"].(map[string]any)["address"] = "[2001:db8::1]:41641\x1b" })},
		{"portmap-bad-protocol", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["protocol"] = "nat-pmp" })},
		{"portmap-none-active", mut(func(m map[string]any) {
			m["portMapping"].(map[string]any)["protocol"] = "none"
			m["portMapping"].(map[string]any)["active"] = true
		})},
		{"portmap-pcp-inactive", mut(func(m map[string]any) {
			m["portMapping"].(map[string]any)["protocol"] = "pcp"
			m["portMapping"].(map[string]any)["active"] = false
		})},
		{"portmap-bad-address", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["address"] = "[2001:0db8::1]:41641" })},
		{"portmap-4in6", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["address"] = "[::ffff:198.51.100.7]:41641" })},
		{"portmap-port-zero", mut(func(m map[string]any) { m["portMapping"].(map[string]any)["address"] = "198.51.100.7:0" })},
		{"latency-negative", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["latencyMs"] = -0.1 })},
		{"latency-negative-zero", strings.Replace(validNetcheckJSON(), `"latencyMs":0`, `"latencyMs":-0`, 1)},
		{"latency-over-max", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["latencyMs"] = 60000.1 })},
		{"latency-overflow", strings.Replace(validNetcheckJSON(), `"latencyMs":12.3`, `"latencyMs":1e309`, 1)},
		{"latency-without-answered", mut(func(m map[string]any) { m["relays"].([]any)[1].(map[string]any)["latencyMs"] = 1.0 })},
		{"relay-bad-uuid", mut(func(m map[string]any) { m["relays"].([]any)[0].(map[string]any)["relayID"] = "not-a-uuid" })},
		{"relay-upper-uuid", mut(func(m map[string]any) {
			m["relays"].([]any)[0].(map[string]any)["relayID"] = strings.ToUpper(testRelayA)
		})},
		{"relay-17", mut(func(m map[string]any) { m["relays"] = seventeenRelays })},
		{"relay-duplicate", mut(func(m map[string]any) {
			m["relays"] = []any{
				map[string]any{"relayID": testRelayA, "home": true, "answered": true, "latencyMs": 1},
				map[string]any{"relayID": testRelayA, "home": false, "answered": true, "latencyMs": 2},
			}
		})},
		{"relay-two-homes", mut(func(m map[string]any) {
			m["relays"] = []any{
				map[string]any{"relayID": testRelayA, "home": true, "answered": true, "latencyMs": 1},
				map[string]any{"relayID": testRelayB, "home": true, "answered": true, "latencyMs": 2},
			}
		})},
	}

	for _, tc := range cases {
		for _, mode := range []string{"", "--json"} {
			name := tc.name
			args := []string{"netcheck"}
			if mode != "" {
				name += "-json"
				args = append(args, mode)
			}
			t.Run(name, func(t *testing.T) {
				var out, errout bytes.Buffer
				r := Runner{
					Stdout: &out,
					Stderr: &errout,
					Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
						return json.RawMessage(tc.body), nil
					}),
				}
				code := r.Run(context.Background(), args)
				if code != 1 || out.Len() != 0 || !strings.Contains(errout.String(), "invalid daemon netcheck response") {
					t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errout.String())
				}
			})
		}
	}
}

func TestPingAndStatusPathField(t *testing.T) {
	t.Run("ping-paths", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			body     string
			wantHead string
			wantPath string
			hasPath  bool
		}{
			{"omitted", `{"transmitted":2,"received":2,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3}`, "PING node-B:\n", "", false},
			{"direct", `{"transmitted":2,"received":2,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3,"path":"direct"}`, "PING node-B via direct WireGuard:\n", "direct", true},
			{"relay", `{"transmitted":2,"received":2,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3,"path":"relay"}`, "PING node-B via relayed WireGuard:\n", "relay", true},
			{"mixed", `{"transmitted":2,"received":2,"rttMinMs":1,"rttAvgMs":2,"rttMaxMs":3,"path":"mixed"}`, "PING node-B via changing paths:\n", "mixed", true},
			{"none", `{"transmitted":2,"received":0,"rttMinMs":0,"rttAvgMs":0,"rttMaxMs":0,"path":"none"}`, "PING node-B without a path:\n", "none", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out, errout bytes.Buffer
				r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return json.RawMessage(tc.body), nil
				})}
				wantCode := 0
				if tc.name == "none" {
					wantCode = 6
				}
				if code := r.Run(context.Background(), []string{"ping", "node-B"}); code != wantCode || !strings.HasPrefix(out.String(), tc.wantHead) {
					t.Fatalf("code=%d want=%d out=%q stderr=%q", code, wantCode, out.String(), errout.String())
				}

				out.Reset()
				errout.Reset()
				if code := r.Run(context.Background(), []string{"ping", "node-B", "--json"}); code != wantCode {
					t.Fatalf("json code=%d want=%d stderr=%q", code, wantCode, errout.String())
				}
				var doc map[string]any
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				v, ok := doc["path"]
				if ok != tc.hasPath || (tc.hasPath && v != tc.wantPath) {
					t.Fatalf("path present=%v val=%v want=%v/%q", ok, v, tc.hasPath, tc.wantPath)
				}
			})
		}
	})

	t.Run("status-paths", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			peerJSON string
			wantLine string
			wantPath string
			hasPath  bool
		}{
			{"omitted", `{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":1796428700}`, "  node-B: 100.64.0.3/32 (last handshake: 1796428700)\n", "", false},
			{"direct", `{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":1796428700,"path":"direct"}`, "  node-B: 100.64.0.3/32 (last handshake: 1796428700, path: direct)\n", "direct", true},
			{"relay", `{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":1796428700,"path":"relay"}`, "  node-B: 100.64.0.3/32 (last handshake: 1796428700, path: relay)\n", "relay", true},
			{"none", `{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":0,"path":"none"}`, "  node-B: 100.64.0.3/32 (last handshake: 0, path: none)\n", "none", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				body := `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[` + tc.peerJSON + `]}`
				var out, errout bytes.Buffer
				r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return json.RawMessage(body), nil
				})}
				if code := r.Run(context.Background(), []string{"status"}); code != 0 || !strings.Contains(out.String(), tc.wantLine) {
					t.Fatalf("code=%d out=%q want=%q stderr=%q", code, out.String(), tc.wantLine, errout.String())
				}

				out.Reset()
				errout.Reset()
				if code := r.Run(context.Background(), []string{"status", "--json"}); code != 0 {
					t.Fatalf("json code=%d stderr=%q", code, errout.String())
				}
				var doc struct {
					Peers []map[string]any `json:"peers"`
				}
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Peers) != 1 {
					t.Fatalf("json err=%v out=%q", err, out.String())
				}
				v, ok := doc.Peers[0]["path"]
				if ok != tc.hasPath || (tc.hasPath && v != tc.wantPath) {
					t.Fatalf("path present=%v val=%v want=%v/%q", ok, v, tc.hasPath, tc.wantPath)
				}
			})
		}
	})

	t.Run("invalid-paths", func(t *testing.T) {
		for _, bad := range []string{`null`, `""`, `"unknown"`, `"DIRECT"`, `"direct\u202e"`, `123`, `[]`} {
			pingBody := `{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1,"path":` + bad + `}`
			statusBody := `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":0,"peers":[{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":0,"path":` + bad + `}]}`
			for _, tc := range []struct {
				args []string
				body string
			}{
				{[]string{"ping", "node-B"}, pingBody},
				{[]string{"ping", "node-B", "--json"}, pingBody},
				{[]string{"status"}, statusBody},
				{[]string{"status", "--json"}, statusBody},
			} {
				var out, errout bytes.Buffer
				r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return json.RawMessage(tc.body), nil
				})}
				if code := r.Run(context.Background(), tc.args); code != 1 || out.Len() != 0 {
					t.Fatalf("%v bad=%s: code=%d out=%q stderr=%q", tc.args, bad, code, out.String(), errout.String())
				}
			}
		}

		mixedStatus := `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":0,"peers":[{"nodeID":"node-B","addresses":["100.64.0.3/32"],"lastHandshake":0,"path":"mixed"}]}`
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(mixedStatus), nil
		})}
		if code := r.Run(context.Background(), []string{"status"}); code != 1 || out.Len() != 0 {
			t.Fatalf("status accepted mixed path: code=%d out=%q stderr=%q", code, out.String(), errout.String())
		}
	})

	t.Run("bidi-and-control-hygiene", func(t *testing.T) {
		target := "node-\u202eb\x1b[31m"
		var out, errout bytes.Buffer
		r := Runner{Stdout: &out, Stderr: &errout, Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"transmitted":1,"received":1,"rttMinMs":1,"rttAvgMs":1,"rttMaxMs":1,"path":"relay"}`), nil
		})}
		if code := r.Run(context.Background(), []string{"ping", target}); code != 0 || errout.Len() != 0 {
			t.Fatalf("code=%d stderr=%q", code, errout.String())
		}
		if strings.ContainsRune(out.String(), '\u202e') || strings.ContainsRune(out.String(), '\x1b') {
			t.Fatalf("ping output retained control/bidi rune: %q", out.String())
		}
		if !strings.Contains(out.String(), " via relayed WireGuard:\n") {
			t.Fatalf("ping output lost path: %q", out.String())
		}

		out.Reset()
		errout.Reset()
		r.Caller = callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
			return json.RawMessage(`{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":0,"peers":[{"nodeID":"peer-\u202eb\u001b","addresses":["100.64.0.3/32"],"lastHandshake":1,"path":"direct"}]}`), nil
		})
		if code := r.Run(context.Background(), []string{"status"}); code != 0 || errout.Len() != 0 {
			t.Fatalf("code=%d stderr=%q", code, errout.String())
		}
		if strings.ContainsRune(out.String(), '\u202e') || strings.ContainsRune(out.String(), '\x1b') {
			t.Fatalf("status output retained control/bidi rune: %q", out.String())
		}
		if !strings.Contains(out.String(), ", path: direct)\n") {
			t.Fatalf("status output lost path: %q", out.String())
		}
	})
}

func assertNetcheckInvariants(t *testing.T, stdout string) {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatal("trailing token in json output")
	}
	udp, ok := doc["udp"].(string)
	if !ok || (udp != "reachable" && udp != "unreachable" && udp != "unknown") {
		t.Fatalf("invalid udp: %v", doc["udp"])
	}
	homeRelay, ok := doc["homeRelay"].(string)
	if !ok {
		t.Fatalf("invalid homeRelay: %v", doc["homeRelay"])
	}
	homeRelayState, ok := doc["homeRelayState"].(string)
	if !ok || (homeRelayState != "connected" && homeRelayState != "disconnected" && homeRelayState != "none") {
		t.Fatalf("invalid homeRelayState: %v", doc["homeRelayState"])
	}
	if (homeRelayState == "none") != (homeRelay == "") {
		t.Fatalf("homeRelay/homeRelayState mismatch: %q %q", homeRelay, homeRelayState)
	}
	if homeRelay != "" && controlproto.ValidateCanonicalUUID(homeRelay) != nil {
		t.Fatalf("non-canonical homeRelay: %q", homeRelay)
	}
	checkFamily := func(key string, want int) {
		fam, ok := doc[key].(map[string]any)
		if !ok {
			t.Fatalf("invalid %s", key)
		}
		mapping, ok := fam["mapping"].(string)
		if !ok || (mapping != "indeterminate" && mapping != "endpoint-independent" && mapping != "port-dependent" && mapping != "address-dependent") {
			t.Fatalf("invalid %s.mapping: %v", key, fam["mapping"])
		}
		addr, ok := fam["address"].(string)
		if !ok {
			t.Fatalf("invalid %s.address", key)
		}
		if addr != "" {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil || !ap.IsValid() || ap.Port() == 0 || ap.String() != addr || ap.Addr().Is4In6() || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() || (want == 4 && !ap.Addr().Is4()) || (want == 6 && !ap.Addr().Is6()) {
				t.Fatalf("invalid %s.address: %q", key, addr)
			}
		}
	}
	checkFamily("ipv4", 4)
	checkFamily("ipv6", 6)

	relays, ok := doc["relays"].([]any)
	if !ok || len(relays) > 16 {
		t.Fatalf("invalid relays len")
	}
	seen := make(map[string]struct{}, len(relays))
	homes := 0
	for _, item := range relays {
		rm, ok := item.(map[string]any)
		if !ok {
			t.Fatal("invalid relay entry")
		}
		id, ok := rm["relayID"].(string)
		if !ok || controlproto.ValidateCanonicalUUID(id) != nil {
			t.Fatalf("invalid relayID: %v", rm["relayID"])
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate relayID: %s", id)
		}
		seen[id] = struct{}{}
		home, ok := rm["home"].(bool)
		if !ok {
			t.Fatal("invalid home")
		}
		if home {
			homes++
		}
		answered, ok := rm["answered"].(bool)
		if !ok {
			t.Fatal("invalid answered")
		}
		num, ok := rm["latencyMs"].(json.Number)
		if !ok {
			t.Fatal("invalid latencyMs")
		}
		lat, err := strconv.ParseFloat(string(num), 64)
		if err != nil || math.IsNaN(lat) || math.IsInf(lat, 0) || lat < 0 || math.Signbit(lat) || lat > 60000 {
			t.Fatalf("invalid latencyMs: %s", num)
		}
		if !answered && lat != 0 {
			t.Fatalf("latency without answered: %v", lat)
		}
	}
	if homes > 1 {
		t.Fatalf("more than one home relay: %d", homes)
	}

	pm, ok := doc["portMapping"].(map[string]any)
	if !ok {
		t.Fatal("invalid portMapping")
	}
	active, ok := pm["active"].(bool)
	if !ok {
		t.Fatal("invalid portMapping.active")
	}
	proto, ok := pm["protocol"].(string)
	if !ok || (proto != "pcp" && proto != "nat_pmp" && proto != "upnp" && proto != "none") {
		t.Fatalf("invalid portMapping.protocol: %v", pm["protocol"])
	}
	if (proto == "none") != (!active) {
		t.Fatalf("portMapping active/protocol mismatch: %v %q", active, proto)
	}
	addr, ok := pm["address"].(string)
	if !ok {
		t.Fatal("invalid portMapping.address")
	}
	if addr != "" {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || !ap.IsValid() || ap.Port() == 0 || ap.String() != addr || ap.Addr().Is4In6() || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			t.Fatalf("invalid portMapping.address: %q", addr)
		}
	}
}

func FuzzNetcheckResult(f *testing.F) {
	f.Add([]byte(validNetcheckJSON()))
	f.Add([]byte(`{"controllerConnected":false,"udp":"unknown","ipv4":{"mapping":"indeterminate","address":""},"ipv6":{"mapping":"indeterminate","address":"[2001:db8::1]:41641"},"homeRelay":"","homeRelayState":"none","relays":[],"portMapping":{"active":false,"protocol":"none","address":""}}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{}`))
	f.Add([]byte(strings.Replace(validNetcheckJSON(), `"latencyMs":12.3`, `"latencyMs":-1`, 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > localclient.MaxResponseBytes+(64<<10) {
			return
		}
		for _, machine := range []bool{false, true} {
			args := []string{"netcheck"}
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
			if code != 0 && code != 1 {
				t.Fatalf("json=%v unexpected exit=%d", machine, code)
			}
			if code == 1 {
				if out.Len() != 0 || !strings.Contains(errout.String(), "invalid daemon netcheck response") || len(errout.String()) > 256 {
					t.Fatalf("json=%v bad failure output: out=%q err=%q", machine, out.String(), errout.String())
				}
				continue
			}
			if errout.Len() != 0 {
				t.Fatalf("json=%v unexpected stderr=%q", machine, errout.String())
			}
			if strictjson.Check(b) != nil {
				t.Fatalf("accepted non-strict json: %q", b)
			}
			if machine {
				assertNetcheckInvariants(t, out.String())
			} else {
				for _, rn := range out.String() {
					if rn != '\n' && (unicode.IsControl(rn) || unicode.Is(unicode.Cf, rn)) {
						t.Fatalf("unsafe rune U+%04X in netcheck output", rn)
					}
				}
			}
		}
	})
}
