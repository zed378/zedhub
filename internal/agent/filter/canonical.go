package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// maxNFTObjects bounds the objects read back from one nft listing.
const maxNFTObjects = 4096

type jsonObject = map[string]any

func payload(protocol, field string) jsonObject {
	return jsonObject{"payload": jsonObject{"protocol": protocol, "field": field}}
}
func meta(key string) jsonObject      { return jsonObject{"meta": jsonObject{"key": key}} }
func concat(values ...any) jsonObject { return jsonObject{"concat": values} }
func match(op string, left, right any) jsonObject {
	return jsonObject{"match": jsonObject{"op": op, "left": left, "right": right}}
}
func jump(target string) jsonObject { return jsonObject{"jump": jsonObject{"target": target}} }
func counted(verdict string) []any {
	return []any{jsonObject{"counter": jsonObject{"packets": 0, "bytes": 0}}, jsonObject{verdict: nil}}
}
func liveTuple(ip, icmp string, reverse bool) jsonObject {
	src, dst := "saddr", "daddr"
	if reverse {
		src, dst = dst, src
	}
	return concat(payload(ip, src), payload(ip, dst), payload(icmp, "id"), payload(icmp, "sequence"))
}

func canonicalSet(table, name string, size int) jsonObject {
	s := jsonObject{"family": "inet", "table": table, "name": name, "size": size}
	switch {
	case isServiceSet(name):
		typ := addressType(name)
		s["type"] = []string{typ, typ, "inet_service"}
		s["flags"] = []string{"interval"}
	case isRouteSet(name):
		typ := addressType(name)
		s["type"] = []string{typ, typ, "inet_proto", "inet_service"}
		s["flags"] = []string{"interval"}
	case isDenySet(name):
		s["type"] = addressType(name)
		s["flags"] = []string{"interval"}
	case isExitSet(name):
		s["type"] = []string{addressType(name), "inet_proto", "inet_service"}
		s["flags"] = []string{"interval"}
	case isFlowSet(name):
		typ := addressType(name)
		s["type"] = []string{typ, "inet_service", typ, "inet_service"}
		s["flags"] = []string{"dynamic", "timeout"}
		s["timeout"] = ShortFlowTimeoutSeconds
		s["gc-interval"] = FlowSetGCIntervalSeconds
	case name == "gate_open":
		s["type"] = "ifname"
		s["flags"] = []string{"timeout"}
	case strings.HasPrefix(name, "live"):
		ip, icmp := "ip", "icmp"
		if name == "live6" {
			ip, icmp = "ip6", "icmpv6"
		}
		s["type"] = jsonObject{"typeof": liveTuple(ip, icmp, false)}
		s["flags"] = []string{"dynamic", "timeout"}
		s["timeout"] = 5
		s["gc-interval"] = 1
	case strings.HasPrefix(name, "grant"):
		typ := addressType(name)
		s["type"] = []string{typ, typ}
	default:
		s["type"] = addressType(name)
	}
	return s
}

// canonicalObjects models the ADR-055/056/204 plan as listed by nftables 1.1.3 and 1.1.6:
// implicit protocol dependencies replace redundant explicit nfproto predicates.
// This is constructed independently of the untrusted readback and its fixtures.
func canonicalObjects(table, ifname string) (map[string]jsonObject, map[string][]jsonObject) {
	objects := map[string]jsonObject{"table/" + table: {"family": "inet", "name": table}}
	rules := make(map[string][]jsonObject)
	addRule := func(chain string, expr ...any) {
		rules[chain] = append(rules[chain], jsonObject{"family": "inet", "table": table, "chain": chain, "expr": expr})
	}
	for name, spec := range expectedBaseChains {
		objects["chain/"+name] = jsonObject{"family": "inet", "table": table, "name": name, "type": "filter", "hook": spec.hook, "prio": spec.prio, "policy": "accept"}
	}
	for _, name := range expectedRegularChains {
		objects["chain/"+name] = jsonObject{"family": "inet", "table": table, "name": name}
	}
	for name, size := range expectedSets {
		objects["set/"+name] = canonicalSet(table, name, size)
	}
	addRule("gate", match("==", meta("iifname"), "@gate_open"), jsonObject{"return": nil})
	addRule("gate", match("==", meta("oifname"), "@gate_open"), jsonObject{"return": nil})
	addRule("gate", counted("drop")...)
	for _, family := range []string{"4", "6"} {
		ip, icmp, protoField, proto := "ip", "icmp", "protocol", "icmp"
		if family == "6" {
			ip, icmp, protoField, proto = "ip6", "icmpv6", "nexthdr", "ipv6-icmp"
		}
		base := func(typ string) []any {
			return []any{match("==", payload(ip, protoField), proto), match("==", payload(icmp, "type"), typ), match("==", payload(icmp, "code"), 0)}
		}
		pair := concat(payload(ip, "saddr"), payload(ip, "daddr"))
		in := append(base("echo-request"), match(">=", payload(icmp, "sequence"), 0), match("==", pair, "@grant_in"+family))
		addRule("echo_in", append(in, counted("accept")...)...)
		reply := append(base("echo-reply"), match("==", liveTuple(ip, icmp, true), "@live"+family))
		addRule("echo_in", append(reply, counted("accept")...)...)
		out := append(base("echo-request"), match("==", pair, "@grant_out"+family))
		add := append(slices.Clone(out), jsonObject{"set": jsonObject{"op": "add", "elem": liveTuple(ip, icmp, false), "set": "@live" + family}})
		addRule("echo_out", add...)
		recorded := append(slices.Clone(out), match("==", liveTuple(ip, icmp, false), "@live"+family))
		addRule("echo_out", append(recorded, counted("accept")...)...)
		// ADR-055 / AB-11: an address-only reply grant still requires all eight header bytes.
		response := append(base("echo-reply"), match(">=", payload(icmp, "sequence"), 0), match("==", concat(payload(ip, "daddr"), payload(ip, "saddr")), "@grant_in"+family))
		addRule("echo_out", append(response, counted("accept")...)...)
	}
	addRule("echo_in", counted("drop")...)
	addRule("echo_out", counted("drop")...)
	addServiceRules(addRule)
	fragment := match("!=", jsonObject{"&": []any{payload("ip", "frag-off"), 16383}}, 0)
	options := match("!=", payload("ip", "hdrlength"), 5)
	v6 := match("!=", payload("ip6", "nexthdr"), jsonObject{"set": []string{"tcp", "udp", "ipv6-icmp"}})
	for _, chain := range []string{"pre_frag", "out_frag", "in_filter", "out_filter"} {
		key := "iifname"
		if strings.HasPrefix(chain, "out") {
			key = "oifname"
		}
		addRule(chain, match("!=", meta(key), ifname), jsonObject{"accept": nil})
		addRule(chain, jump("gate"))
		addRule(chain, append([]any{fragment}, counted("drop")...)...)
		addRule(chain, append([]any{options}, counted("drop")...)...)
		if chain == "in_filter" || chain == "out_filter" {
			src, dst, direction := "peer", "self", "in"
			if chain == "out_filter" {
				src, dst, direction = "self", "peer", "out"
			}
			dispatch := func(ip, protoField, n string) {
				ends := []any{match("==", payload(ip, "saddr"), "@"+src+n), match("==", payload(ip, "daddr"), "@"+dst+n)}
				for _, service := range []struct{ proto, last string }{{"tcp", "urgptr"}, {"udp", "checksum"}} {
					addRule(chain, append(slices.Clone(ends), match("==", payload(ip, protoField), service.proto),
						match(">=", payload(service.proto, service.last), 0), jump(service.proto+"_"+direction))...)
				}
				addRule(chain, append(slices.Clone(ends), jump("echo_"+direction))...)
			}
			dispatch("ip", "protocol", "4")
			addRule(chain, append([]any{v6}, counted("drop")...)...)
			dispatch("ip6", "nexthdr", "6")
			for _, f := range []struct{ ip, n string }{{"ip", "4"}, {"ip6", "6"}} {
				field := "daddr"
				if chain == "out_filter" {
					field = "saddr"
				}
				addRule(chain, match("==", payload(f.ip, field), "@self"+f.n), jump("route_"+direction))
			}
			addRule(chain, counted("drop")...)
		} else {
			addRule(chain, append([]any{v6}, counted("drop")...)...)
			addRule(chain, append([]any{match("!=", meta("nfproto"), jsonObject{"set": []string{"ipv4", "ipv6"}})}, counted("drop")...)...)
		}
	}
	addRouteRules(addRule, ifname, fragment, options, v6)
	return objects, rules
}

// addServiceRules models the TCP and UDP rules of ADR-204.
func addServiceRules(addRule func(string, ...any)) {
	families := []struct{ ip, n string }{{"ip", "4"}, {"ip6", "6"}}
	pair := func(ip, proto string, reply bool) jsonObject {
		if reply {
			return concat(payload(ip, "daddr"), payload(ip, "saddr"), payload(proto, "sport"))
		}
		return concat(payload(ip, "saddr"), payload(ip, "daddr"), payload(proto, "dport"))
	}
	flow := func(ip, proto string, reply bool) jsonObject {
		if reply {
			return concat(payload(ip, "daddr"), payload(proto, "dport"), payload(ip, "saddr"), payload(proto, "sport"))
		}
		return concat(payload(ip, "saddr"), payload(proto, "sport"), payload(ip, "daddr"), payload(proto, "dport"))
	}
	write := func(op, set string, elem jsonObject, timeout int) jsonObject {
		if timeout != 0 {
			elem = jsonObject{"elem": jsonObject{"val": elem, "timeout": timeout}}
		}
		return jsonObject{"set": jsonObject{"op": op, "elem": elem, "set": "@" + set}}
	}
	synAck := jsonObject{"&": []any{payload("tcp", "flags"), jsonObject{"|": []string{"syn", "ack"}}}}
	opening, notOpening := match("==", synAck, "syn"), match("!=", synAck, "syn")
	accept := func(chain string, expr ...any) { addRule(chain, append(expr, counted("accept")...)...) }

	short := map[string]jsonObject{"tcp": match("<", payload("tcp", "doff"), 5), "udp": match("<", payload("udp", "length"), 8)}
	for _, proto := range []string{"tcp", "udp"} {
		// Only TCP tells a reply from the first packet of a connection.
		var reply []any
		if proto == "tcp" {
			reply = []any{notOpening}
		}
		for _, chain := range []string{proto + "_in", proto + "_out"} {
			addRule(chain, append([]any{short[proto]}, counted("drop")...)...)
		}
		for _, f := range families {
			forward, back := flow(f.ip, proto, false), flow(f.ip, proto, true)
			live := proto + "_flow" + f.n

			accept(proto+"_in", match("==", pair(f.ip, proto, false), "@"+proto+"_in"+f.n))
			accept(proto+"_in", append(slices.Clone(reply), match("==", pair(f.ip, proto, true), "@"+proto+"_out"+f.n), match("==", back, "@"+live))...)

			accept(proto+"_out", append(slices.Clone(reply), match("==", pair(f.ip, proto, true), "@"+proto+"_in"+f.n))...)
			addRule(proto+"_out", match("==", pair(f.ip, proto, false), "@"+proto+"_out"+f.n), jump(proto+"_track"))

			if proto == "tcp" {
				closed := "tcp_fin" + f.n
				addRule("tcp_track", opening, write("delete", closed, forward, 0))
				addRule("tcp_track", opening, write("update", live, forward, ShortFlowTimeoutSeconds))
				addRule("tcp_track", match("in", payload("tcp", "flags"), []string{"fin", "rst"}), write("update", closed, forward, 0))
				addRule("tcp_track", notOpening, match("==", forward, "@"+closed), write("update", live, forward, ShortFlowTimeoutSeconds))
				addRule("tcp_track", notOpening, match("!=", forward, "@"+closed), write("update", live, forward, TCPFlowTimeoutSeconds))
			} else {
				addRule("udp_track", write("update", live, forward, ShortFlowTimeoutSeconds))
			}
			accept(proto+"_track", match("==", forward, "@"+live))
		}
		for _, chain := range []string{"_in", "_track", "_out"} {
			addRule(proto+chain, counted("drop")...)
		}
	}
}

func addressType(set string) string {
	if strings.HasSuffix(set, "6") {
		return "ipv6_addr"
	}
	return "ipv4_addr"
}

func canonicalEqual(got, want any) bool {
	// Marshal both sides so program-built integers and decoded json.Number agree.
	a, err := json.Marshal(got)
	if err != nil {
		return false
	}
	b, err := json.Marshal(want)
	return err == nil && bytes.Equal(a, b)
}

// decodeUnique rejects duplicate JSON keys rather than letting the last key win
// (P1-09, AB-04), with a recursion bound independent of the byte bound.
func decodeUnique(d *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, ErrReadbackMismatch
	}
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		m := jsonObject{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return nil, e
			}
			key, ok := k.(string)
			if !ok {
				return nil, ErrReadbackMismatch
			}
			if _, exists := m[key]; exists {
				return nil, ErrReadbackMismatch
			}
			v, e := decodeUnique(d, depth+1)
			if e != nil {
				return nil, e
			}
			m[key] = v
		}
		_, err = d.Token()
		return m, err
	case json.Delim('['):
		a := []any{}
		for d.More() {
			v, e := decodeUnique(d, depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		_, err = d.Token()
		return a, err
	default:
		return tok, nil
	}
}

func uintJSON(v any, max uint64) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(string(n), 10, 64)
	return u, err == nil && u <= max
}

// decodeListing returns the objects of one bounded nft listing.
func decodeListing(raw []byte) ([]any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := decodeUnique(d, 0)
	if err != nil {
		return nil, ErrReadbackMismatch
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, ErrReadbackMismatch
	}
	root, ok := v.(jsonObject)
	if !ok || len(root) != 1 {
		return nil, ErrReadbackMismatch
	}
	entries, ok := root["nftables"].([]any)
	if !ok || len(entries) > maxNFTObjects {
		return nil, ErrReadbackMismatch
	}
	return entries, nil
}

// validMetainfo requires a supported nftables version and JSON schema v1
// (ADR-100, ADR-227, Hard rule 16).
func validMetainfo(obj jsonObject) bool {
	ver, okV := obj["version"].(string)
	rel, okR := obj["release_name"].(string)
	return len(obj) == 3 && okV && isSupportedNFTVersion(ver) && okR && rel != "" && canonicalEqual(obj["json_schema_version"], 1)
}

// verifySetObject checks a listed set, without its handle, against the plan.
func verifySetObject(name string, obj, want jsonObject, ifname string) error {
	if elems, exists := obj["elem"]; exists {
		a, ok := elems.([]any)
		if !ok || verifyElements(name, a, ifname) != nil {
			return ErrReadbackMismatch
		}
		delete(obj, "elem")
	}
	if f, exists := obj["flags"]; exists {
		a, ok := f.([]any)
		if !ok {
			return ErrReadbackMismatch
		}
		flags := []string{}
		for _, v := range a {
			s, ok := v.(string)
			if !ok {
				return ErrReadbackMismatch
			}
			flags = append(flags, s)
		}
		slices.Sort(flags)
		obj["flags"] = flags
	}
	if !canonicalEqual(obj, want) {
		return fmt.Errorf("%w: object set/%s", ErrReadbackMismatch, name)
	}
	return nil
}

// verifyCanonicalSet checks the listing of a single set.
func verifyCanonicalSet(raw []byte, table, ifname, name string) error {
	entries, err := decodeListing(raw)
	if err != nil {
		return err
	}
	size, known := expectedSets[name]
	if !known || len(entries) != 2 {
		return ErrReadbackMismatch
	}
	head, ok := entries[0].(jsonObject)
	if !ok || len(head) != 1 {
		return ErrReadbackMismatch
	}
	info, ok := head["metainfo"].(jsonObject)
	if !ok || !validMetainfo(info) {
		return ErrReadbackMismatch
	}
	body, ok := entries[1].(jsonObject)
	if !ok || len(body) != 1 {
		return ErrReadbackMismatch
	}
	obj, ok := body["set"].(jsonObject)
	if !ok || !dropHandle(obj) {
		return ErrReadbackMismatch
	}
	return verifySetObject(name, obj, canonicalSet(table, name, size), ifname)
}

// dropHandle removes the kernel handle, which is observational.
func dropHandle(obj jsonObject) bool {
	h, exists := obj["handle"]
	if !exists {
		return true
	}
	delete(obj, "handle")
	_, ok := uintJSON(h, ^uint64(0))
	return ok
}

func verifyCanonical(raw []byte, table, ifname string) error {
	if ValidateTableName(table) != nil || ValidateInterfaceName(ifname) != nil {
		return ErrReadbackMismatch
	}
	entries, err := decodeListing(raw)
	if err != nil {
		return err
	}
	objects, rules := canonicalObjects(table, ifname)
	return compareListing(entries, objects, rules, ifname)
}

// compareListing requires exactly the planned objects and rules of one table.
func compareListing(entries []any, objects map[string]jsonObject, rules map[string][]jsonObject, ifname string) error {
	seen := map[string]bool{}
	ruleIndex := map[string]int{}
	hasMeta := false
	for _, item := range entries {
		entry, ok := item.(jsonObject)
		if !ok || len(entry) != 1 {
			return ErrReadbackMismatch
		}
		for kind, val := range entry {
			obj, ok := val.(jsonObject)
			if !ok {
				return ErrReadbackMismatch
			}
			if kind == "metainfo" {
				if hasMeta || !validMetainfo(obj) {
					return ErrReadbackMismatch
				}
				hasMeta = true
				continue
			}
			if !dropHandle(obj) {
				return ErrReadbackMismatch
			}
			switch kind {
			case "table", "chain", "set":
				name, ok := obj["name"].(string)
				if !ok {
					return ErrReadbackMismatch
				}
				key := kind + "/" + name
				want, exists := objects[key]
				if !exists || seen[key] {
					return ErrReadbackMismatch
				}
				seen[key] = true
				if kind == "set" {
					if err := verifySetObject(name, obj, want, ifname); err != nil {
						return err
					}
					continue
				}
				if !canonicalEqual(obj, want) {
					return fmt.Errorf("%w: object %s", ErrReadbackMismatch, key)
				}
			case "rule":
				chain, ok := obj["chain"].(string)
				if !ok || ruleIndex[chain] >= len(rules[chain]) {
					return ErrReadbackMismatch
				}
				expr, ok := obj["expr"].([]any)
				if !ok {
					return ErrReadbackMismatch
				}
				for _, e := range expr {
					m, ok := e.(jsonObject)
					if !ok {
						return ErrReadbackMismatch
					}
					if c, exists := m["counter"]; exists {
						counter, ok := c.(jsonObject)
						if !ok || len(counter) != 2 {
							return ErrReadbackMismatch
						}
						for _, key := range []string{"packets", "bytes"} {
							if _, ok := uintJSON(counter[key], ^uint64(0)); !ok {
								return ErrReadbackMismatch
							}
							counter[key] = 0
						}
					}
				}
				if !canonicalEqual(obj, rules[chain][ruleIndex[chain]]) {
					return fmt.Errorf("%w: rule %s/%d", ErrReadbackMismatch, chain, ruleIndex[chain])
				}
				ruleIndex[chain]++
			default:
				return ErrReadbackMismatch
			}
		}
	}
	if !hasMeta || len(seen) != len(objects) {
		return ErrReadbackMismatch
	}
	for chain, want := range rules {
		if ruleIndex[chain] != len(want) {
			return ErrReadbackMismatch
		}
	}
	return nil
}

func verifyElements(name string, elems []any, ifname string) error {
	if len(elems) > expectedSets[name] {
		return ErrReadbackMismatch
	}
	if isServiceSet(name) {
		_, err := decodeServiceElements(name, elems)
		return err
	}
	if isRouteSet(name) {
		_, err := decodeRouteElements(name, elems)
		return err
	}
	if isDenySet(name) {
		_, err := decodeDenyElements(name, elems)
		return err
	}
	if isExitSet(name) {
		_, err := decodeExitElements(name, elems)
		return err
	}
	seen := map[string]bool{}
	for _, elem := range elems {
		val := elem
		var key string
		if name == "gate_open" || strings.HasPrefix(name, "live") || isFlowSet(name) {
			wrapper, ok := elem.(jsonObject)
			if !ok || len(wrapper) != 1 {
				return ErrReadbackMismatch
			}
			details, ok := wrapper["elem"].(jsonObject)
			if !ok {
				return ErrReadbackMismatch
			}
			maxTimeout := uint64(86400)
			switch {
			case strings.HasPrefix(name, "live"):
				maxTimeout = 5
			case strings.HasPrefix(name, "tcp_flow"):
				maxTimeout = TCPFlowTimeoutSeconds
			case name != "gate_open":
				maxTimeout = ShortFlowTimeoutSeconds
			}
			timeout := maxTimeout
			if t, exists := details["timeout"]; exists {
				var valid bool
				timeout, valid = uintJSON(t, maxTimeout)
				if !valid || timeout == 0 {
					return ErrReadbackMismatch
				}
			} else if name == "gate_open" {
				return ErrReadbackMismatch
			}
			if _, ok := uintJSON(details["expires"], timeout); !ok {
				return ErrReadbackMismatch
			}
			for k := range details {
				if k != "val" && k != "timeout" && k != "expires" {
					return ErrReadbackMismatch
				}
			}
			val = details["val"]
			if name == "gate_open" {
				if val != ifname {
					return ErrReadbackMismatch
				}
				key = ifname
			} else {
				c, ok := val.(jsonObject)
				if !ok || len(c) != 1 {
					return ErrReadbackMismatch
				}
				a, ok := c["concat"].([]any)
				if !ok || len(a) != 4 {
					return ErrReadbackMismatch
				}
				wantV4 := strings.HasSuffix(name, "4")
				addressAt, fieldAt := [2]int{0, 1}, [2]int{2, 3}
				if isFlowSet(name) {
					addressAt, fieldAt = [2]int{0, 2}, [2]int{1, 3}
				}
				var addrs [2]netip.Addr
				var fields [2]uint64
				for i := range 2 {
					var okA, okF bool
					addrs[i], okA = parseElementAddress(a[addressAt[i]], wantV4)
					fields[i], okF = uintJSON(a[fieldAt[i]], 65535)
					if !okA || !okF {
						return ErrReadbackMismatch
					}
				}
				key = fmt.Sprintf("%s|%s|%d|%d", addrs[0], addrs[1], fields[0], fields[1])
			}
		} else if strings.HasPrefix(name, "grant") {
			c, ok := val.(jsonObject)
			if !ok || len(c) != 1 {
				return ErrReadbackMismatch
			}
			a, ok := c["concat"].([]any)
			if !ok || len(a) != 2 {
				return ErrReadbackMismatch
			}
			wantV4 := strings.HasSuffix(name, "4")
			a0, ok0 := parseElementAddress(a[0], wantV4)
			a1, ok1 := parseElementAddress(a[1], wantV4)
			if !ok0 || !ok1 || a0 == a1 {
				return ErrReadbackMismatch
			}
			key = a0.String() + "|" + a1.String()
		} else {
			addr, ok := parseElementAddress(val, strings.HasSuffix(name, "4"))
			if !ok {
				return ErrReadbackMismatch
			}
			key = addr.String()
		}
		if seen[key] {
			return ErrReadbackMismatch
		}
		seen[key] = true
	}
	return nil
}

func parseElementAddress(v any, v4 bool) (netip.Addr, bool) {
	s, ok := v.(string)
	if !ok {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !validFilterAddr(a, v4) {
		return netip.Addr{}, false
	}
	return a, true
}

// decodeServiceElements reads the permissions of one TCP or UDP set. nft lists a
// single port as a number and more ports as a range.
func decodeServiceElements(name string, elems []any) ([]admission.ServicePermission, error) {
	v4 := strings.HasSuffix(name, "4")
	out := make([]admission.ServicePermission, 0, len(elems))
	for _, elem := range elems {
		c, ok := elem.(jsonObject)
		if !ok || len(c) != 1 {
			return nil, ErrReadbackMismatch
		}
		a, ok := c["concat"].([]any)
		if !ok || len(a) != 3 {
			return nil, ErrReadbackMismatch
		}
		src, okS := parseElementAddress(a[0], v4)
		dst, okD := parseElementAddress(a[1], v4)
		ends := []any{a[2], a[2]}
		r, isRange := a[2].(jsonObject)
		if isRange {
			if ends, ok = r["range"].([]any); !ok || len(r) != 1 || len(ends) != 2 {
				return nil, ErrReadbackMismatch
			}
		}
		from, okF := uintJSON(ends[0], 65535)
		to, okT := uintJSON(ends[1], 65535)
		if !okS || !okD || !okF || !okT || isRange && from == to {
			return nil, ErrReadbackMismatch
		}
		out = append(out, admission.ServicePermission{Src: src, Dst: dst, Ports: admission.PortRange{From: uint16(from), To: uint16(to)}}) // #nosec G115 -- uintJSON bounds both to 65535.
	}
	slices.SortFunc(out, compareService)
	if !validServiceEntries(out, v4) {
		return nil, ErrReadbackMismatch
	}
	return out, nil
}
