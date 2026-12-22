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

// canonicalObjects models the ADR-055/056 plan as listed by nftables 1.1.6:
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
		s := jsonObject{"family": "inet", "table": table, "name": name, "size": size}
		switch {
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
			typ := "ipv4_addr"
			if strings.HasSuffix(name, "6") {
				typ = "ipv6_addr"
			}
			s["type"] = []string{typ, typ}
		default:
			typ := "ipv4_addr"
			if strings.HasSuffix(name, "6") {
				typ = "ipv6_addr"
			}
			s["type"] = typ
		}
		objects["set/"+name] = s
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
	fragment := match("!=", jsonObject{"&": []any{payload("ip", "frag-off"), 16383}}, 0)
	v6 := match("!=", payload("ip6", "nexthdr"), "ipv6-icmp")
	for _, chain := range []string{"pre_frag", "out_frag", "in_filter", "out_filter"} {
		key := "iifname"
		if strings.HasPrefix(chain, "out") {
			key = "oifname"
		}
		addRule(chain, match("!=", meta(key), ifname), jsonObject{"accept": nil})
		addRule(chain, jump("gate"))
		addRule(chain, append([]any{fragment}, counted("drop")...)...)
		if chain == "in_filter" || chain == "out_filter" {
			src, dst, target := "peer", "self", "echo_in"
			if chain == "out_filter" {
				src, dst, target = "self", "peer", "echo_out"
			}
			addRule(chain, match("==", payload("ip", "saddr"), "@"+src+"4"), match("==", payload("ip", "daddr"), "@"+dst+"4"), jump(target))
			addRule(chain, append([]any{v6}, counted("drop")...)...)
			addRule(chain, match("==", payload("ip6", "saddr"), "@"+src+"6"), match("==", payload("ip6", "daddr"), "@"+dst+"6"), jump(target))
			addRule(chain, counted("drop")...)
		} else {
			addRule(chain, append([]any{v6}, counted("drop")...)...)
			addRule(chain, append([]any{match("!=", meta("nfproto"), jsonObject{"set": []string{"ipv4", "ipv6"}})}, counted("drop")...)...)
		}
	}
	for _, key := range []string{"iifname", "oifname"} {
		addRule("fwd_filter", append([]any{match("==", meta(key), ifname)}, counted("drop")...)...)
	}
	return objects, rules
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

func verifyCanonical(raw []byte, table, ifname string) error {
	if ValidateTableName(table) != nil || ValidateInterfaceName(ifname) != nil {
		return ErrReadbackMismatch
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := decodeUnique(d, 0)
	if err != nil {
		return ErrReadbackMismatch
	}
	if _, err = d.Token(); err != io.EOF {
		return ErrReadbackMismatch
	}
	root, ok := v.(jsonObject)
	if !ok || len(root) != 1 {
		return ErrReadbackMismatch
	}
	entries, ok := root["nftables"].([]any)
	if !ok || len(entries) > maxNFTObjects {
		return ErrReadbackMismatch
	}
	objects, rules := canonicalObjects(table, ifname)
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
				ver, okV := obj["version"].(string)
				rel, okR := obj["release_name"].(string)
				// ADR-100 / Hard rule 16: require exact Phase 1 nftables version and JSON schema v1.
				if hasMeta || len(obj) != 3 || !okV || ver != supportedNFTVersion || !okR || rel == "" || !canonicalEqual(obj["json_schema_version"], 1) {
					return ErrReadbackMismatch
				}
				hasMeta = true
				continue
			}
			if h, exists := obj["handle"]; exists {
				if _, ok := uintJSON(h, ^uint64(0)); !ok {
					return ErrReadbackMismatch
				}
				delete(obj, "handle")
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
	seen := map[string]bool{}
	for _, elem := range elems {
		val := elem
		var key string
		if name == "gate_open" || strings.HasPrefix(name, "live") {
			wrapper, ok := elem.(jsonObject)
			if !ok || len(wrapper) != 1 {
				return ErrReadbackMismatch
			}
			details, ok := wrapper["elem"].(jsonObject)
			if !ok {
				return ErrReadbackMismatch
			}
			maxTimeout := uint64(86400)
			if name != "gate_open" {
				maxTimeout = 5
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
				addrs := make([]netip.Addr, 2)
				for _, i := range []int{0, 1} {
					addr, ok := parseElementAddress(a[i], wantV4)
					if !ok {
						return ErrReadbackMismatch
					}
					addrs[i] = addr
				}
				fields := make([]uint64, 2)
				for _, i := range []int{2, 3} {
					u, ok := uintJSON(a[i], 65535)
					if !ok {
						return ErrReadbackMismatch
					}
					fields[i-2] = u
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
