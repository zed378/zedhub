package filter

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/subnet"
)

// The route sets hold what this node reaches behind subnet routers (out) and what
// others reach behind this one (in). An element is source, destination range,
// protocol and port range. Echo has no port, so its element covers every value
// that the port field of a lookup can read from an ICMP header (ADR-214).

type routeSet struct {
	name    string
	v4      bool
	entries []admission.RoutePermission
}

func routeSets(p admission.FilterPolicy) []routeSet {
	return []routeSet{
		{"route_in4", true, p.RouteIn4}, {"route_in6", false, p.RouteIn6},
		{"route_out4", true, p.RouteOut4}, {"route_out6", false, p.RouteOut6},
	}
}

func isRouteSet(name string) bool { return strings.HasPrefix(name, "route_") }

func routeProtocol(p admission.RuleProtocol, v4 bool) string {
	switch p {
	case admission.RuleTCP:
		return "tcp"
	case admission.RuleUDP:
		return "udp"
	case admission.RuleEcho:
		if v4 {
			return "icmp"
		}
		return "ipv6-icmp"
	}
	return ""
}

func writeRouteSets(b *strings.Builder) {
	for _, set := range routeSets(admission.FilterPolicy{}) {
		typ := addressType(set.name)
		fmt.Fprintf(b, "  set %s {\n    type %s . %s . inet_proto . inet_service\n    flags interval\n    size %d\n  }\n", set.name, typ, typ, subnet.MaxSegments)
	}
}

// writeRouteChains writes the rules for traffic through subnet routers. The
// client keeps the state of its connections, as in ADR-204, and refuses a reply
// without one. The router only checks the permission on every packet.
func writeRouteChains(b *strings.Builder, ifname string) {
	families := []struct{ ip, n string }{{"ip", "4"}, {"ip6", "6"}}
	const (
		tcp        = "meta l4proto tcp tcp urgptr >= 0 tcp doff >= 5"
		udp        = "meta l4proto udp udp checksum >= 0 udp length >= 8"
		notOpening = "tcp flags & (syn | ack) != syn"
	)
	lookup := func(chain, target, set string, reply bool) {
		src, dst, port := "saddr", "daddr", "dport"
		if reply {
			src, dst, port = dst, src, "sport"
		}
		fmt.Fprintf(b, "  chain %s {\n", chain)
		for _, f := range families {
			fmt.Fprintf(b, "    %[1]s %[2]s . %[1]s %[3]s . meta l4proto . th %[4]s @%[5]s%[6]s jump %[7]s\n", f.ip, src, dst, port, set, f.n, target)
		}
		// An exit permission covers every other destination, so what is not the
		// internet is refused first (ADR-216).
		for _, f := range families {
			fmt.Fprintf(b, "    %s %s @exit_deny%s counter drop\n", f.ip, dst, f.n)
		}
		for _, f := range families {
			fmt.Fprintf(b, "    %s %s . meta l4proto . th %s @%s%s jump %s\n", f.ip, src, port, strings.Replace(set, "route", "exit", 1), f.n, target)
		}
		b.WriteString("    counter drop\n  }\n")
	}
	echo := func(typ, rest string) {
		for _, f := range families {
			if f.n == "4" {
				fmt.Fprintf(b, "    ip protocol icmp icmp type %s icmp code 0 %s\n", typ, strings.NewReplacer("IP", "ip", "ICMP", "icmp", "LIVE", "live4").Replace(rest))
			} else {
				fmt.Fprintf(b, "    ip6 nexthdr ipv6-icmp icmpv6 type %s icmpv6 code 0 %s\n", typ, strings.NewReplacer("IP", "ip6", "ICMP", "icmpv6", "LIVE", "live6").Replace(rest))
			}
		}
	}
	const liveOut = "IP saddr . IP daddr . ICMP id . ICMP sequence"

	b.WriteString("  chain route_open {\n")
	fmt.Fprintf(b, "    %s jump tcp_track\n    %s jump udp_track\n", tcp, udp)
	echo("echo-request", "add @LIVE { "+liveOut+" }")
	echo("echo-request", liveOut+" @LIVE counter accept")
	b.WriteString("    counter drop\n  }\n  chain route_reply {\n")
	for _, f := range families {
		fmt.Fprintf(b, "    %[3]s %[4]s %[1]s daddr . tcp dport . %[1]s saddr . tcp sport @tcp_flow%[2]s counter accept\n", f.ip, f.n, tcp, notOpening)
		fmt.Fprintf(b, "    %[3]s %[1]s daddr . udp dport . %[1]s saddr . udp sport @udp_flow%[2]s counter accept\n", f.ip, f.n, udp)
	}
	echo("echo-reply", "IP daddr . IP saddr . ICMP id . ICMP sequence @LIVE counter accept")
	b.WriteString("    counter drop\n  }\n  chain route_serve {\n")
	fmt.Fprintf(b, "    %s counter accept\n    %s counter accept\n", tcp, udp)
	echo("echo-request", "ICMP sequence >= 0 counter accept")
	b.WriteString("    counter drop\n  }\n  chain route_answer {\n")
	fmt.Fprintf(b, "    %s %s counter accept\n    %s counter accept\n", tcp, notOpening, udp)
	echo("echo-reply", "ICMP sequence >= 0 counter accept")
	b.WriteString("    counter drop\n  }\n")

	lookup("route_out", "route_open", "route_out", false)
	lookup("route_in", "route_reply", "route_out", true)
	lookup("fwd_serve", "route_serve", "route_in", false)
	lookup("fwd_answer", "route_answer", "route_in", true)
	// A packet from the tunnel never goes back into it: a router connects a LAN,
	// not two devices of the network.
	fmt.Fprintf(b, `  chain fwd_in {
    jump gate
    oifname %q counter drop
    jump fwd_serve
  }
  chain fwd_out {
    jump gate
    meta nfproto ipv4 ip frag-off & 0x3fff != 0 counter drop
    meta nfproto ipv4 ip hdrlength != 5 counter drop
    meta nfproto ipv6 ip6 nexthdr != { tcp, udp, ipv6-icmp } counter drop
    jump fwd_answer
  }
`, ifname)
}

// addRouteRules models the rules of writeRouteChains as nft lists them.
func addRouteRules(addRule func(string, ...any), ifname string, fragment, options, v6 jsonObject) {
	families := []struct{ ip, icmp, n, field, proto string }{{"ip", "icmp", "4", "protocol", "icmp"}, {"ip6", "icmpv6", "6", "nexthdr", "ipv6-icmp"}}
	accept := func(chain string, expr ...any) { addRule(chain, append(expr, counted("accept")...)...) }
	tcp := []any{match(">=", payload("tcp", "urgptr"), 0), match(">=", payload("tcp", "doff"), 5)}
	udp := []any{match(">=", payload("udp", "checksum"), 0), match(">=", payload("udp", "length"), 8)}
	notOpening := match("!=", jsonObject{"&": []any{payload("tcp", "flags"), jsonObject{"|": []string{"syn", "ack"}}}}, "syn")
	flow := func(ip, proto string) jsonObject {
		return match("==", concat(payload(ip, "daddr"), payload(proto, "dport"), payload(ip, "saddr"), payload(proto, "sport")), "@"+proto+"_flow"+familySuffix(ip))
	}
	echo := func(i int, typ string) []any {
		f := families[i]
		return []any{match("==", payload(f.ip, f.field), f.proto), match("==", payload(f.icmp, "type"), typ), match("==", payload(f.icmp, "code"), 0)}
	}

	addRule("route_open", append(slices.Clone(tcp), jump("tcp_track"))...)
	addRule("route_open", append(slices.Clone(udp), jump("udp_track"))...)
	for i, f := range families {
		addRule("route_open", append(echo(i, "echo-request"), jsonObject{"set": jsonObject{"op": "add", "elem": liveTuple(f.ip, f.icmp, false), "set": "@live" + f.n}})...)
	}
	for i, f := range families {
		accept("route_open", append(echo(i, "echo-request"), match("==", liveTuple(f.ip, f.icmp, false), "@live"+f.n))...)
	}
	for _, f := range families {
		accept("route_reply", append(slices.Clone(tcp), notOpening, flow(f.ip, "tcp"))...)
		accept("route_reply", append(slices.Clone(udp), flow(f.ip, "udp"))...)
	}
	accept("route_serve", tcp...)
	accept("route_serve", udp...)
	accept("route_answer", append(slices.Clone(tcp), notOpening)...)
	accept("route_answer", udp...)
	for i, f := range families {
		accept("route_reply", append(echo(i, "echo-reply"), match("==", liveTuple(f.ip, f.icmp, true), "@live"+f.n))...)
		accept("route_serve", append(echo(i, "echo-request"), match(">=", payload(f.icmp, "sequence"), 0))...)
		accept("route_answer", append(echo(i, "echo-reply"), match(">=", payload(f.icmp, "sequence"), 0))...)
	}
	for _, c := range []struct {
		chain, target, direction string
		reply                    bool
	}{
		{"route_out", "route_open", "_out", false}, {"route_in", "route_reply", "_out", true},
		{"fwd_serve", "route_serve", "_in", false}, {"fwd_answer", "route_answer", "_in", true},
	} {
		local, remote, port := "saddr", "daddr", "dport"
		if c.reply {
			local, remote, port = "daddr", "saddr", "sport"
		}
		for _, f := range families {
			addRule(c.chain, match("==", concat(payload(f.ip, local), payload(f.ip, remote), meta("l4proto"), payload("th", port)), "@route"+c.direction+f.n), jump(c.target))
		}
		for _, f := range families {
			addRule(c.chain, append([]any{match("==", payload(f.ip, remote), "@exit_deny"+f.n)}, counted("drop")...)...)
		}
		for _, f := range families {
			addRule(c.chain, match("==", concat(payload(f.ip, local), meta("l4proto"), payload("th", port)), "@exit"+c.direction+f.n), jump(c.target))
		}
	}
	for _, chain := range []string{"route_open", "route_reply", "route_serve", "route_answer", "route_out", "route_in", "fwd_serve", "fwd_answer"} {
		addRule(chain, counted("drop")...)
	}
	addRule("fwd_in", jump("gate"))
	addRule("fwd_in", append([]any{match("==", meta("oifname"), ifname)}, counted("drop")...)...)
	addRule("fwd_in", jump("fwd_serve"))
	addRule("fwd_out", jump("gate"))
	for _, refused := range []jsonObject{fragment, options, v6} {
		addRule("fwd_out", append([]any{refused}, counted("drop")...)...)
	}
	addRule("fwd_out", jump("fwd_answer"))
	addRule("fwd_filter", match("==", meta("iifname"), ifname), jump("fwd_in"))
	addRule("fwd_filter", match("==", meta("oifname"), ifname), jump("fwd_out"))
}

func familySuffix(ip string) string {
	if ip == "ip6" {
		return "6"
	}
	return "4"
}

// validRouteEntries expects sorted entries. The kernel refuses an element that
// overlaps another one.
func validRouteEntries(sorted []admission.RoutePermission, v4 bool) bool {
	for i, e := range sorted {
		echo := e.Protocol == admission.RuleEcho
		if !validFilterAddr(e.Src, v4) || !validFilterAddr(e.First, v4) || !validFilterAddr(e.Last, v4) || e.Last.Less(e.First) ||
			routeProtocol(e.Protocol, v4) == "" || echo != (e.Ports == admission.PortRange{}) || !echo && (e.Ports.From == 0 || e.Ports.From > e.Ports.To) {
			return false
		}
		if i == 0 {
			continue
		}
		prev := sorted[i-1]
		if prev.Src != e.Src || prev.Protocol != e.Protocol || prev.Last.Less(e.First) {
			continue
		}
		if prev.First != e.First || prev.Last != e.Last || prev.Ports.To >= e.Ports.From {
			return false
		}
	}
	return len(sorted) <= subnet.MaxSegments
}

func writeRouteElements(b *strings.Builder, tableName string, set routeSet) error {
	entries := slices.Clone(set.entries)
	slices.SortFunc(entries, admission.CompareRoutes)
	if !validRouteEntries(entries, set.v4) {
		return fmt.Errorf("%w: invalid permission in %s", ErrTransactionFailed, set.name)
	}
	if len(entries) == 0 {
		return nil
	}
	fmt.Fprintf(b, "add element inet %s %s { ", tableName, set.name)
	for i, e := range entries {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(b, "%s . %s", e.Src, e.First)
		if e.Last != e.First {
			fmt.Fprintf(b, "-%s", e.Last)
		}
		from, to := e.Ports.From, e.Ports.To
		if e.Protocol == admission.RuleEcho {
			from, to = 0, 65535
		}
		fmt.Fprintf(b, " . %s . %d", routeProtocol(e.Protocol, set.v4), from)
		if to != from {
			fmt.Fprintf(b, "-%d", to)
		}
	}
	b.WriteString(" }\n")
	return nil
}

// decodeRouteElements reads the elements of one route set as nft lists them.
func decodeRouteElements(name string, elems []any) ([]admission.RoutePermission, error) {
	v4 := strings.HasSuffix(name, "4")
	out := make([]admission.RoutePermission, 0, len(elems))
	for _, elem := range elems {
		c, ok := elem.(jsonObject)
		if !ok || len(c) != 1 {
			return nil, ErrReadbackMismatch
		}
		a, ok := c["concat"].([]any)
		if !ok || len(a) != 4 {
			return nil, ErrReadbackMismatch
		}
		var e admission.RoutePermission
		var okS, okD, okP bool
		e.Src, okS = parseElementAddress(a[0], v4)
		e.First, e.Last, okD = parseAddressRange(a[1], v4)
		e.Ports, okP = parsePortRange(a[3])
		if !okS || !okD || !okP {
			return nil, ErrReadbackMismatch
		}
		for _, p := range []admission.RuleProtocol{admission.RuleTCP, admission.RuleUDP, admission.RuleEcho} {
			if a[2] == routeProtocol(p, v4) {
				e.Protocol = p
			}
		}
		if e.Protocol == admission.RuleEcho {
			if e.Ports != (admission.PortRange{From: 0, To: 65535}) {
				return nil, ErrReadbackMismatch
			}
			e.Ports = admission.PortRange{}
		}
		out = append(out, e)
	}
	slices.SortFunc(out, admission.CompareRoutes)
	if !validRouteEntries(out, v4) {
		return nil, ErrReadbackMismatch
	}
	return out, nil
}

// parseAddressRange accepts an address, a prefix and a range: nft shows a range
// as a prefix if it is one.
func parseAddressRange(v any, v4 bool) (first, last netip.Addr, ok bool) {
	r, isObject := v.(jsonObject)
	if !isObject {
		first, ok = parseElementAddress(v, v4)
		return first, first, ok
	}
	if len(r) != 1 {
		return first, last, false
	}
	if ends, isRange := r["range"].([]any); isRange && len(ends) == 2 {
		var okF, okL bool
		first, okF = parseElementAddress(ends[0], v4)
		last, okL = parseElementAddress(ends[1], v4)
		return first, last, okF && okL && first.Less(last)
	}
	p, isPrefix := r["prefix"].(jsonObject)
	if !isPrefix || len(p) != 2 {
		return first, last, false
	}
	first, okF := parseElementAddress(p["addr"], v4)
	bits, okL := uintJSON(p["len"], 128)
	if !okF || !okL || int(bits) >= first.BitLen() { // #nosec G115 -- at most 128.
		return first, last, false
	}
	prefix := netip.PrefixFrom(first, int(bits)) // #nosec G115 -- at most 128.
	return first, subnet.LastAddr(prefix), prefix == prefix.Masked()
}

func parsePortRange(v any) (admission.PortRange, bool) {
	ends := []any{v, v}
	r, isRange := v.(jsonObject)
	if isRange {
		var ok bool
		if ends, ok = r["range"].([]any); !ok || len(r) != 1 || len(ends) != 2 {
			return admission.PortRange{}, false
		}
	}
	from, okF := uintJSON(ends[0], 65535)
	to, okT := uintJSON(ends[1], 65535)
	return admission.PortRange{From: uint16(from), To: uint16(to)}, okF && okT && (!isRange || from < to) // #nosec G115 -- uintJSON bounds both to 65535.
}

// decodeElements keeps numbers as text, like the listing that was verified.
func decodeElements(raw []json.RawMessage) ([]any, error) {
	out := make([]any, len(raw))
	for i, r := range raw {
		d := json.NewDecoder(strings.NewReader(string(r)))
		d.UseNumber()
		if err := d.Decode(&out[i]); err != nil {
			return nil, ErrReadbackMismatch
		}
	}
	return out, nil
}
