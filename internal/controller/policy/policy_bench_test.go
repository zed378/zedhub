package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	benchTagAll = 2001
	benchTagA   = 2002
	benchTagB   = 2003
)

func benchUUID(n int) string {
	return fmt.Sprintf("%08x-0000-4000-8000-000000000000", n)
}

func benchID(b *testing.B, n int) store.ID {
	b.Helper()
	v, err := store.ParseID(benchUUID(n))
	if err != nil {
		b.Fatal(err)
	}
	return v
}

// benchFacts builds a 50-node dual-stack network with 4 users and 3 tags:
// tagAll on all 50 nodes, tagA on nodes 0..24, and tagB on nodes 25..49.
func benchFacts(b *testing.B) Facts {
	b.Helper()
	tagAll := benchID(b, benchTagAll)
	tagA := benchID(b, benchTagA)
	tagB := benchID(b, benchTagB)
	f := Facts{
		IPv4Prefix: netip.MustParsePrefix("100.64.1.0/24"),
		IPv6Prefix: netip.MustParsePrefix("fd12:3456:789a::/48"),
		Nodes:      make([]Node, 0, MaxNodes),
		Users:      make(map[store.ID]bool, 4),
		Tags:       map[store.ID]bool{tagAll: true, tagA: true, tagB: true},
	}
	for u := range 4 {
		f.Users[benchID(b, 1001+u)] = true
	}
	v4 := netip.MustParseAddr("100.64.1.1")
	v6 := netip.MustParseAddr("fd12:3456:789a::1:0")
	for i := range MaxNodes {
		owner := benchID(b, 1001+(i%4))
		tags := []store.ID{tagAll, tagB}
		if i < 25 {
			tags[1] = tagA
		}
		f.Nodes = append(f.Nodes, Node{
			ID:    benchID(b, i+1),
			Owner: &owner,
			Tags:  tags,
			IPv4:  v4,
			IPv6:  v6,
		})
		v4, v6 = v4.Next(), v6.Next()
	}
	return f
}

// buildTypicalDoc builds a valid 20-rule document covering groups, users, tags,
// nodes, IPv4 ip/cidr selectors, TCP, UDP and echo, with 4 passing tests.
// Total work: 5*1274 + 5*24 + 5*49 + 5*2 + 7 = 6,752 units.
func buildTypicalDoc() []byte {
	groups := `[{"name":"clients","users":["` + benchUUID(1001) + `","` + benchUUID(1002) + `"]}]`
	rules := make([]string, 0, 20)
	for r := range 20 {
		switch r % 4 {
		case 0:
			rules = append(rules, fmt.Sprintf(
				`{"sources":["group:clients"],"destinations":["tag:%s"],"protocol":"tcp","destinationPorts":[%d]}`,
				benchUUID(benchTagB), 8000+r,
			))
		case 1:
			rules = append(rules, fmt.Sprintf(
				`{"sources":["user:%s"],"destinations":["node:%s"],"protocol":"tcp","destinationPorts":[%d]}`,
				benchUUID(1003), benchUUID(1), 8000+r,
			))
		case 2:
			rules = append(rules, fmt.Sprintf(
				`{"sources":["ip:100.64.1.1"],"destinations":["cidr:100.64.1.0/26"],"protocol":"udp","destinationPorts":[%d]}`,
				5000+r,
			))
		case 3:
			rules = append(rules, fmt.Sprintf(
				`{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}`,
				benchUUID(r+1), benchUUID(r+2),
			))
		}
	}
	tests := []string{
		fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"tcp","destinationPort":8000,"expect":"allow"}`, benchUUID(1), benchUUID(26)),
		fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"tcp","destinationPort":22,"expect":"deny"}`, benchUUID(1), benchUUID(26)),
		`{"source":"ip:100.64.1.1","destination":"ip:100.64.1.2","protocol":"udp","destinationPort":5002,"expect":"allow"}`,
		fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"echo","destinationPort":"none","expect":"deny"}`, benchUUID(5), benchUUID(4)),
	}
	return []byte(`{"version":1,"groups":` + groups + `,"allow":[` + strings.Join(rules, ",") + `],"tests":[` + strings.Join(tests, ",") + `]}`)
}

// buildNearLimitDoc builds a valid document with 99,258 work units (MaxWork is
// 100,000): 2*(50*50-50)*20 = 98,000 plus 2*(25*25)*1 = 1,250 plus 4*2 = 8.
func buildNearLimitDoc() []byte {
	ports := make([]string, 20)
	for i := range ports {
		ports[i] = strconv.Itoa(i + 1)
	}
	rules := []string{
		fmt.Sprintf(
			`{"sources":["tag:%s"],"destinations":["tag:%s"],"protocol":"tcp","destinationPorts":[%s]}`,
			benchUUID(benchTagAll), benchUUID(benchTagAll), strings.Join(ports, ","),
		),
		fmt.Sprintf(
			`{"sources":["tag:%s"],"destinations":["tag:%s"],"protocol":"udp","destinationPorts":[53]}`,
			benchUUID(benchTagA), benchUUID(benchTagB),
		),
	}
	tests := []string{
		fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"tcp","destinationPort":20,"expect":"allow"}`, benchUUID(1), benchUUID(2)),
		fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"tcp","destinationPort":21,"expect":"deny"}`, benchUUID(1), benchUUID(2)),
		fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"udp","destinationPort":53,"expect":"allow"}`, benchUUID(1), benchUUID(26)),
		fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":"udp","destinationPort":53,"expect":"deny"}`, benchUUID(26), benchUUID(1)),
	}
	return []byte(`{"version":1,"groups":[],"allow":[` + strings.Join(rules, ",") + `],"tests":[` + strings.Join(tests, ",") + `]}`)
}

func BenchmarkPolicyValidateBounded(b *testing.B) {
	f := benchFacts(b)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", []byte(`{"version":1,"groups":[],"allow":[],"tests":[]}`)},
		{"typical", buildTypicalDoc()},
		{"near-limit", buildNearLimitDoc()},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			doc, err := Parse(tc.raw)
			if err != nil {
				b.Fatalf("Parse(%s): %+v", tc.name, err)
			}
			if _, err := Check(doc, f); err != nil {
				b.Fatalf("Check(%s): %+v", tc.name, err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.raw)))
			b.ResetTimer()
			for range b.N {
				d, err := Parse(tc.raw)
				if err != nil {
					b.Fatal(err)
				}
				p, err := Check(d, f)
				if err != nil {
					b.Fatal(err)
				}
				if len(p.Tests()) != len(d.Tests) {
					b.Fatal("test result count mismatch")
				}
			}
		})
	}
}
