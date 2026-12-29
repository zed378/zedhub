package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/subnet"
)

func TestParseAdvertiseRoutesValidOrder(t *testing.T) {
	const head = `{"controllerID":"controller.example","caFile":"/ca"`
	sixteen := make([]string, subnet.MaxPerNode)
	wantSixteen := make([]netip.Prefix, subnet.MaxPerNode)
	for i := range sixteen {
		p := fmt.Sprintf("192.0.2.%d/32", i)
		sixteen[subnet.MaxPerNode-1-i] = `"` + p + `"`
		wantSixteen[i] = netip.MustParsePrefix(p)
	}
	cases := []struct {
		name string
		tail string
		want []netip.Prefix
	}{
		{name: "omitted", tail: "", want: nil},
		{name: "empty", tail: `,"advertiseRoutes":[]`, want: []netip.Prefix{}},
		{
			name: "unsorted mixed families",
			tail: `,"advertiseRoutes":["2001:db8:2::/48","203.0.113.0/24","192.0.2.0/24","2001:db8:1::/48"]`,
			want: []netip.Prefix{
				netip.MustParsePrefix("192.0.2.0/24"),
				netip.MustParsePrefix("203.0.113.0/24"),
				netip.MustParsePrefix("2001:db8:1::/48"),
				netip.MustParsePrefix("2001:db8:2::/48"),
			},
		},
		{
			name: "16 entries",
			tail: `,"advertiseRoutes":[` + strings.Join(sixteen, ",") + `]`,
			want: wantSixteen,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(head + tc.tail + "}"))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if !slices.Equal(cfg.AdvertiseRoutes, tc.want) {
				t.Fatalf("AdvertiseRoutes = %v, want %v", cfg.AdvertiseRoutes, tc.want)
			}
		})
	}
}

func TestAB19_ParseAdvertiseRoutesRefusals(t *testing.T) {
	const head = `{"controllerID":"controller.example","caFile":"/ca",`
	seventeen := make([]string, subnet.MaxPerNode+1)
	for i := range seventeen {
		seventeen[i] = fmt.Sprintf(`"192.0.2.%d/32"`, i)
	}
	cases := []struct {
		name string
		body string
	}{
		{"null", `"advertiseRoutes":null`},
		{"object", `"advertiseRoutes":{}`},
		{"string", `"advertiseRoutes":"192.0.2.0/24"`},
		{"number", `"advertiseRoutes":1`},
		{"bool", `"advertiseRoutes":true`},
		{"null entry", `"advertiseRoutes":[null]`},
		{"mixed null entry", `"advertiseRoutes":["192.0.2.0/24",null]`},
		{"number entry", `"advertiseRoutes":[123]`},
		{"overlap ipv4", `"advertiseRoutes":["192.0.2.0/24","192.0.2.128/25"]`},
		{"overlap ipv6", `"advertiseRoutes":["2001:db8::/32","2001:db8:1::/48"]`},
		{"duplicate", `"advertiseRoutes":["192.0.2.0/24","192.0.2.0/24"]`},
		{"host bits ipv4", `"advertiseRoutes":["192.0.2.1/24"]`},
		{"host bits ipv6", `"advertiseRoutes":["2001:db8::1/32"]`},
		{"default ipv4", `"advertiseRoutes":["0.0.0.0/0"]`},
		{"default ipv6", `"advertiseRoutes":["::/0"]`},
		{"loopback ipv4", `"advertiseRoutes":["127.0.0.0/8"]`},
		{"loopback ipv6", `"advertiseRoutes":["::1/128"]`},
		{"link-local ipv4", `"advertiseRoutes":["169.254.0.0/16"]`},
		{"link-local ipv6", `"advertiseRoutes":["fe80::/10"]`},
		{"multicast ipv4", `"advertiseRoutes":["224.0.0.0/4"]`},
		{"multicast ipv6", `"advertiseRoutes":["ff00::/8"]`},
		{"17 entries", `"advertiseRoutes":[` + strings.Join(seventeen, ",") + `]`},
		{"repeated key", `"advertiseRoutes":["192.0.2.0/24"],"advertiseRoutes":["198.51.100.0/24"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if cfg, err := Parse([]byte(head + tc.body + "}")); err == nil || cfg != nil {
				t.Fatalf("accepted %s: %+v", tc.name, cfg)
			}
		})
	}
}

func TestAB19_ParseAdvertiseExit(t *testing.T) {
	const head = `{"controllerID":"controller.example","caFile":"/ca"`
	for tail, want := range map[string][]string{
		``: nil, `,"advertiseExit":[]`: nil, `,"advertiseExit":["ipv4"]`: {"ipv4"}, `,"advertiseExit":["ipv6","ipv4"]`: {"ipv4", "ipv6"},
	} {
		cfg, err := Parse([]byte(head + tail + "}"))
		if err != nil || !slices.Equal(cfg.AdvertiseExit, want) || cfg.OffersExit("ipv6") != slices.Contains(want, "ipv6") {
			t.Errorf("%s: %+v, %v", tail, cfg, err)
		}
	}
	for _, value := range []string{`null`, `true`, `"ipv4"`, `[null]`, `["ipv4","ipv4"]`, `["0.0.0.0/0"]`, `["IPv4"]`} {
		if cfg, err := Parse([]byte(head + `,"advertiseExit":` + value + "}")); err == nil || cfg != nil {
			t.Errorf("accepted %s", value)
		}
	}
}
