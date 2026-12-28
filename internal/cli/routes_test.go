package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestStatusTextSubnetRoutes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
		omit []string
	}{
		{
			name: "old status without route fields",
			body: `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"peers":[]}`,
			omit: []string{"Offered subnet routes:", "does not forward", "Subnet routes not used"},
		},
		{
			name: "waiting offer",
			body: `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"advertisedRoutes":["192.0.2.0/24"],"advertisedState":"waiting","peers":[]}`,
			want: []string{"Offered subnet routes: 192.0.2.0/24 (not sent yet)"},
		},
		{
			name: "accepted offer",
			body: `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"advertisedRoutes":["192.0.2.0/24","2001:db8:50::/48"],"advertisedState":"accepted","peers":[]}`,
			want: []string{"Offered subnet routes: 192.0.2.0/24, 2001:db8:50::/48 (the controller has the list; each route needs approval)"},
		},
		{
			name: "refused offer",
			body: `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"advertisedRoutes":["192.0.2.0/24"],"advertisedState":"refused","peers":[]}`,
			want: []string{"Offered subnet routes: 192.0.2.0/24 (the controller refused the list)"},
		},
		{
			name: "unsupported offer",
			body: `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"advertisedRoutes":["192.0.2.0/24"],"advertisedState":"unsupported","peers":[]}`,
			want: []string{"Offered subnet routes: 192.0.2.0/24 (the controller does not support subnet routes)"},
		},
		{
			name: "forwarding off and conflicts",
			body: `{"state":"connected","controllerConnected":true,"nodeID":"node-A","networkID":"net-A","addresses":["100.64.0.2/32"],"gateOpen":true,"leaseExpires":1796428800,"advertisedRoutes":["192.0.2.0/24","2001:db8:50::/48"],"advertisedState":"accepted","forwardingOff":["ipv4","ipv6"],"routeConflicts":["198.51.100.0/24","203.0.113.0/24"],"peers":[]}`,
			want: []string{
				"This host does not forward ipv4 and ipv6. Subnet routes need it: enable forwarding with sysctl.",
				"Subnet routes not used, because this host is in the same network: 198.51.100.0/24, 203.0.113.0/24",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errout bytes.Buffer
			r := Runner{
				Stdout: &out,
				Stderr: &errout,
				Caller: callFunc(func(context.Context, string, string, any) (json.RawMessage, error) {
					return json.RawMessage(tc.body), nil
				}),
			}
			if code := r.Run(context.Background(), []string{"status"}); code != 0 || errout.Len() != 0 {
				t.Fatalf("code=%d stderr=%q", code, errout.String())
			}
			text := out.String()
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("output missing %q:\n%s", w, text)
				}
			}
			for _, o := range tc.omit {
				if strings.Contains(text, o) {
					t.Errorf("output unexpectedly contained %q:\n%s", o, text)
				}
			}
		})
	}
}
