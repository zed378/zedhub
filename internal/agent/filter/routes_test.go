package filter

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/subnet"
)

func routePerm(src, first, last string, proto admission.RuleProtocol, from, to uint16) admission.RoutePermission {
	return admission.RoutePermission{
		Src:      netip.MustParseAddr(src),
		First:    netip.MustParseAddr(first),
		Last:     netip.MustParseAddr(last),
		Protocol: proto,
		Ports:    admission.PortRange{From: from, To: to},
	}
}

func TestAB10_RoutePermissionRefusals(t *testing.T) {
	const (
		s4, d4a, d4b = "100.64.0.1", "192.0.2.0", "192.0.2.10"
		s6, d6a, d6b = "fd00:db8::1", "2001:db8:50::", "2001:db8:50::10"
	)
	many := make([]admission.RoutePermission, subnet.MaxSegments+1)
	for i := range many {
		many[i] = routePerm(s4, d4a, d4b, admission.RuleTCP, uint16(i+1), uint16(i+1)) // #nosec G115 -- below 65535.
	}
	cases := []struct {
		name   string
		policy admission.FilterPolicy
	}{
		{"ipv6 in route_in4", admission.FilterPolicy{RouteIn4: []admission.RoutePermission{routePerm(s6, d6a, d6b, admission.RuleTCP, 80, 80)}}},
		{"ipv4 in route_out6", admission.FilterPolicy{RouteOut6: []admission.RoutePermission{routePerm(s4, d4a, d4b, admission.RuleTCP, 80, 80)}}},
		{"reversed address range", admission.FilterPolicy{RouteOut4: []admission.RoutePermission{routePerm(s4, d4b, d4a, admission.RuleTCP, 80, 80)}}},
		{"reversed port range", admission.FilterPolicy{RouteIn4: []admission.RoutePermission{routePerm(s4, d4a, d4b, admission.RuleUDP, 90, 80)}}},
		{"port zero", admission.FilterPolicy{RouteIn4: []admission.RoutePermission{routePerm(s4, d4a, d4b, admission.RuleTCP, 0, 80)}}},
		{"echo with ports", admission.FilterPolicy{RouteOut4: []admission.RoutePermission{routePerm(s4, d4a, d4b, admission.RuleEcho, 80, 80)}}},
		{"overlapping address ranges", admission.FilterPolicy{RouteOut4: []admission.RoutePermission{
			routePerm(s4, "192.0.2.0", "192.0.2.20", admission.RuleTCP, 80, 80),
			routePerm(s4, "192.0.2.10", "192.0.2.30", admission.RuleTCP, 80, 80),
		}}},
		{"overlapping port ranges", admission.FilterPolicy{RouteIn6: []admission.RoutePermission{
			routePerm(s6, d6a, d6b, admission.RuleTCP, 80, 90),
			routePerm(s6, d6a, d6b, admission.RuleTCP, 90, 100),
		}}},
		{"too many entries", admission.FilterPolicy{RouteOut4: many}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if script, err := RenderReplaceSets("zhlab-unit", tc.policy); !errors.Is(err, ErrTransactionFailed) || script != "" {
				t.Fatalf("got script=%d bytes err=%v, want ErrTransactionFailed", len(script), err)
			}
		})
	}
	if _, err := RenderReplaceSets("zhlab-unit", admission.FilterPolicy{RouteOut4: many[:subnet.MaxSegments]}); err != nil {
		t.Fatalf("largest route set refused: %v", err)
	}
}

func TestAB11_ReadbackComparesEveryRouteSet(t *testing.T) {
	snap := readServiceSnapshot(t)
	want := fixturePolicy()
	if err := VerifyStaticSets(snap, want, "zhlab-wg"); err != nil {
		t.Fatal(err)
	}
	for i, set := range routeSets(want) {
		if len(set.entries) == 0 {
			t.Fatalf("%s fixture has no entries", set.name)
		}
		wider := slices.Clone(set.entries)
		wider[0].Last = wider[0].Last.Next()
		for change, entries := range map[string][]admission.RoutePermission{
			"missing": set.entries[1:],
			"wider":   wider,
		} {
			p := fixturePolicy()
			*[]*[]admission.RoutePermission{&p.RouteIn4, &p.RouteIn6, &p.RouteOut4, &p.RouteOut6}[i] = entries
			if VerifyStaticSets(snap, p, "zhlab-wg") == nil {
				t.Errorf("%s with a %s entry verified", set.name, change)
			}
		}
	}
}

func TestDecodeRouteElementsMalformed(t *testing.T) {
	echoFull := jsonObject{"range": []any{json.Number("0"), json.Number("65535")}}
	elem := func(src, dst, proto, port any) jsonObject {
		return jsonObject{"concat": []any{src, dst, proto, port}}
	}
	cases := []struct {
		name  string
		set   string
		elems []any
	}{
		{"non-object", "route_in4", []any{"bad"}},
		{"extra object key", "route_in4", []any{jsonObject{"concat": []any{}, "extra": 1}}},
		{"wrong concat len", "route_in4", []any{jsonObject{"concat": []any{"100.64.0.1", "192.0.2.1", "tcp"}}}},
		{"wrong family src", "route_in4", []any{elem("fd00:db8::1", "192.0.2.1", "tcp", json.Number("80"))}},
		{"wrong family dst", "route_in6", []any{elem("fd00:db8::1", "192.0.2.1", "tcp", json.Number("80"))}},
		{"reversed addr range", "route_in4", []any{elem("100.64.0.1", jsonObject{"range": []any{"192.0.2.10", "192.0.2.1"}}, "tcp", json.Number("80"))}},
		{"equal addr range", "route_in4", []any{elem("100.64.0.1", jsonObject{"range": []any{"192.0.2.1", "192.0.2.1"}}, "tcp", json.Number("80"))}},
		{"extra range key", "route_in4", []any{elem("100.64.0.1", jsonObject{"range": []any{"192.0.2.1", "192.0.2.2"}, "x": 1}, "tcp", json.Number("80"))}},
		{"non-canonical prefix", "route_in4", []any{elem("100.64.0.1", jsonObject{"prefix": jsonObject{"addr": "192.0.2.1", "len": json.Number("24")}}, "tcp", json.Number("80"))}},
		{"host prefix", "route_in4", []any{elem("100.64.0.1", jsonObject{"prefix": jsonObject{"addr": "192.0.2.1", "len": json.Number("32")}}, "tcp", json.Number("80"))}},
		{"unknown proto", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "sctp", json.Number("80"))}},
		{"icmpv6 in v4", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "ipv6-icmp", echoFull)}},
		{"icmp in v6", "route_in6", []any{elem("fd00:db8::1", "2001:db8:50::1", "icmp", echoFull)}},
		{"echo narrow port range", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "icmp", jsonObject{"range": []any{json.Number("0"), json.Number("10")}})}},
		{"echo single port", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "icmp", json.Number("0"))}},
		{"tcp port zero", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "tcp", json.Number("0"))}},
		{"reversed port range", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "udp", jsonObject{"range": []any{json.Number("90"), json.Number("80")}})}},
		{"equal port range", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "udp", jsonObject{"range": []any{json.Number("80"), json.Number("80")}})}},
		{"port too large", "route_in4", []any{elem("100.64.0.1", "192.0.2.1", "tcp", json.Number("65536"))}},
		{"overlap", "route_in4", []any{
			elem("100.64.0.1", jsonObject{"prefix": jsonObject{"addr": "192.0.2.0", "len": json.Number("24")}}, "tcp", json.Number("80")),
			elem("100.64.0.1", "192.0.2.10", "tcp", json.Number("80")),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := decodeRouteElements(tc.set, tc.elems); !errors.Is(err, ErrReadbackMismatch) || got != nil {
				t.Fatalf("got %+v, err=%v; want ErrReadbackMismatch", got, err)
			}
		})
	}
}

func FuzzDecodeRouteElements(f *testing.F) {
	f.Add(`[{"concat":["100.64.0.2",{"prefix":{"addr":"198.51.100.0","len":24}},"tcp",{"range":[8000,8010]}]}]`)
	f.Add(`[{"concat":["100.64.0.2",{"range":["198.51.100.1","198.51.100.20"]},"icmp",{"range":[0,65535]}]}]`)
	f.Add(`[{"concat":["fd00:db8::2","2001:db8:51::10","udp",53]}]`)
	f.Add(`[]`)
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		d := json.NewDecoder(strings.NewReader(raw))
		d.UseNumber()
		var elems []any
		if d.Decode(&elems) != nil {
			return
		}
		for _, tc := range []struct {
			name string
			v4   bool
		}{{"route_in4", true}, {"route_in6", false}} {
			got, err := decodeRouteElements(tc.name, elems)
			if err != nil {
				continue
			}
			if !slices.IsSortedFunc(got, admission.CompareRoutes) {
				t.Fatalf("%s returned unsorted entries: %+v", tc.name, got)
			}
			if !validRouteEntries(got, tc.v4) {
				t.Fatalf("%s returned invalid entries: %+v", tc.name, got)
			}
		}
	})
}
