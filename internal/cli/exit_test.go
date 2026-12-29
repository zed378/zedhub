package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/cli/localclient"
)

type exitCaller struct {
	method, payload, result string
	err                     error
}

func (c *exitCaller) Call(_ context.Context, _, method string, payload any) (json.RawMessage, error) {
	b, err := json.Marshal(payload)
	c.method, c.payload = method, string(b)
	if err == nil {
		err = c.err
	}
	return json.RawMessage(c.result), err
}

func runExit(c *exitCaller, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Runner{Stdout: &out, Stderr: &errOut, Caller: c}.Run(context.Background(), args)
	return code, out.String(), errOut.String()
}

const exitList = `{"exits":[{"nodeID":"33333333-3333-4333-8333-333333333333","name":"berlin","families":["ipv4"],"selected":true}]}`

func TestExitCommands(t *testing.T) {
	for _, tc := range []struct {
		args, payload string
		want          []string
	}{
		{"exit list", `{"action":"list"}`, []string{"Exit nodes (1):", "berlin: ipv4 (selected)"}},
		{"exit list --json", `{"action":"list"}`, []string{`"selected":true`}},
		{"exit set berlin", `{"action":"set","node":"berlin"}`, []string{"through berlin only", "can read everything", "local network is blocked", "zedhub exit clear"}},
		{"exit set berlin --allow-lan --dns 192.0.2.53,2001:db8::53", `{"action":"set","node":"berlin","allow_lan":true,"dns":["192.0.2.53","2001:db8::53"]}`, []string{"stays reachable"}},
		{"exit clear", `{"action":"clear"}`, []string{"leaves this host directly"}},
	} {
		c := &exitCaller{result: exitList}
		code, out, errOut := runExit(c, strings.Fields(tc.args)...)
		if code != 0 || c.method != "exit" || c.payload != tc.payload || errOut != "" {
			t.Errorf("%s: code %d, %s %s, %s", tc.args, code, c.method, c.payload, errOut)
		}
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: output %q lacks %q", tc.args, out, want)
			}
		}
	}
	for _, args := range []string{"exit", "exit up", "exit list x", "exit clear --allow-lan", "exit clear --dns=", "exit set", "exit set a b", "exit set a --dns name", "exit set a --dns=", "exit set a --dns 1.1.1.1,1.1.1.1", "status --allow-lan"} {
		c := &exitCaller{}
		if code, _, _ := runExit(c, strings.Fields(args)...); code != 2 || c.method != "" {
			t.Errorf("%s: code %d, method %q", args, code, c.method)
		}
	}
	for code, want := range map[string]struct {
		exit int
		text string
	}{"DNS_REQUIRED": {2, "--dns"}, "EXIT_OFFERED": {2, "advertiseExit"}, "DNS_NOT_MANAGED": {2, "dnsMode"}, "POLICY_DENIED": {6, "zedhub exit list"}, "NOT_CONNECTED": {4, "not connected"}} {
		if got, _, text := runExit(&exitCaller{err: &localclient.RemoteError{Code: code}}, "exit", "set", "a"); got != want.exit || !strings.Contains(text, want.text) {
			t.Errorf("%s: %d %q", code, got, text)
		}
	}
	for _, bad := range []string{`{}`, `{"exits":[{"nodeID":"x","name":"","families":["ipv4"],"selected":false}]}`, strings.Replace(exitList, `"ipv4"`, "", 1)} {
		if code, _, _ := runExit(&exitCaller{result: bad}, "exit", "list"); code != 1 {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestExitStatusText(t *testing.T) {
	base := `{"state":"down","controllerConnected":false,"nodeID":"n","networkID":"w","addresses":[],"gateOpen":false,"leaseExpires":0,"peers":[],`
	for fields, want := range map[string]string{
		`"exitSelected":"n1","exitState":"active","exitBlockedFamilies":["ipv6"]`:           "Exit node: n1 (in use)\nBlocked, because the exit node does not carry it for this node: ipv6",
		`"exitSelected":"n1","exitState":"revoked"`:                                         "no longer allowed",
		`"exitState":"blocked"`:                                                             "Exit node: unknown (not in use yet",
		`"exitSelected":"n1","exitState":"offline","dnsState":"active"`:                     "DNS through the exit node: active",
		`"exitOffered":["ipv4"],"exitOfferedState":"accepted","exitForwardingOff":["ipv4"]`: "each address family needs approval",
	} {
		if code, out, _ := runExit(&exitCaller{result: base + fields + "}"}, "status"); code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %q", fields, code, out)
		}
	}
	if _, out, _ := runExit(&exitCaller{result: `{"state":"down","exitSelected":true}`}, "down"); !strings.Contains(out, "stays blocked") {
		t.Errorf("down: %q", out)
	}
}
