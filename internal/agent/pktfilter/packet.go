package pktfilter

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
)

const (
	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10

	liveTimeout  = filter.LiveSetTimeoutSeconds * time.Second
	shortTimeout = filter.ShortFlowTimeoutSeconds * time.Second
	flowTimeout  = filter.TCPFlowTimeoutSeconds * time.Second
	sweepEvery   = filter.LiveSetGCIntervalSeconds * time.Second
)

type message int

const (
	messageOther message = iota
	messageRequest
	messageReply
)

// packet holds the header fields that a decision needs.
type packet struct {
	src, dst     netip.Addr
	family       int // index of the tables: 0 for IPv4, 1 for IPv6
	protocol     admission.RuleProtocol
	sport, dport uint16
	flags        byte
	message      message
	id, sequence uint16
}

// opening reports a SYN without ACK, the first packet of a connection.
func (p *packet) opening() bool { return p.flags&(flagSYN|flagACK) == flagSYN }

type flowKey struct {
	local, remote         netip.Addr
	localPort, remotePort uint16
}

type echoKey struct {
	local, remote netip.Addr
	id, sequence  uint16
}

// parse reads a packet and refuses everything that no rule could accept:
// fragments, IPv4 options, IPv6 extension headers, other protocols and headers
// that are cut short.
func parse(b []byte) (packet, bool) {
	var p packet
	var transport []byte
	var number byte
	if len(b) == 0 {
		return p, false
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 || b[0]&0x0f != 5 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) ||
			binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
			return p, false
		}
		p.src, p.dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		number, transport = b[9], b[20:]
	case 6:
		if len(b) < 40 || int(binary.BigEndian.Uint16(b[4:6])) != len(b)-40 {
			return p, false
		}
		p.family = 1
		p.src, p.dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		number, transport = b[6], b[40:]
	default:
		return p, false
	}
	request, reply := byte(8), byte(0)
	if p.family == 1 {
		request, reply = 128, 129
	}
	switch {
	case number == 6:
		if len(transport) < 20 || transport[12]>>4 < 5 {
			return p, false
		}
		p.protocol, p.flags = admission.RuleTCP, transport[13]
	case number == 17:
		if len(transport) < 8 || binary.BigEndian.Uint16(transport[4:6]) < 8 {
			return p, false
		}
		p.protocol = admission.RuleUDP
	case number == 1 && p.family == 0, number == 58 && p.family == 1:
		if len(transport) < 8 || transport[1] != 0 {
			return p, false
		}
		p.protocol = admission.RuleEcho
		switch transport[0] {
		case request:
			p.message = messageRequest
		case reply:
			p.message = messageReply
		default:
			return p, false
		}
		p.id, p.sequence = binary.BigEndian.Uint16(transport[4:6]), binary.BigEndian.Uint16(transport[6:8])
		return p, true
	default:
		return p, false
	}
	p.sport, p.dport = binary.BigEndian.Uint16(transport[0:2]), binary.BigEndian.Uint16(transport[2:4])
	return p, true
}

// Inbound decides about a packet that WireGuard decrypted.
func (f *Filter) Inbound(b []byte) bool { return f.decide(b, (*Filter).inbound) }

// Outbound decides about a packet that this computer sends into the tunnel, and
// remembers what it opens.
func (f *Filter) Outbound(b []byte) bool { return f.decide(b, (*Filter).outbound) }

func (f *Filter) decide(b []byte, rule func(*Filter, *packet, time.Duration) bool) bool {
	p, ok := parse(b)
	f.mu.Lock()
	defer f.mu.Unlock()
	if ok {
		now := f.clock()
		ok = f.isOpen(now) && rule(f, &p, now)
	}
	if ok {
		f.stats.Accepted++
	} else {
		f.stats.Dropped++
	}
	return ok
}

func (f *Filter) inbound(p *packet, now time.Duration) bool {
	// A packet for any other address would be forwarded (ADR-218).
	if _, ok := f.rules.self[p.dst]; !ok {
		return false
	}
	flow := flowKey{p.dst, p.src, p.dport, p.sport}
	reply := pair{p.dst, p.src}
	if _, ok := f.rules.peer[p.src]; !ok {
		return f.rules.routed(p.dst, p.src, p.protocol, p.sport) && f.answers(p, flow, now)
	}
	in := pair{p.src, p.dst}
	switch p.protocol {
	case admission.RuleTCP:
		return allows(f.rules.tcpIn, in, p.dport) || allows(f.rules.tcpOut, reply, p.sport) && f.answers(p, flow, now)
	case admission.RuleUDP:
		return allows(f.rules.udpIn, in, p.dport) || allows(f.rules.udpOut, reply, p.sport) && f.answers(p, flow, now)
	case admission.RuleEcho:
		if p.message == messageRequest {
			_, ok := f.rules.echoIn[in]
			return ok
		}
		return f.answers(p, flow, now)
	}
	return false
}

// answers reports whether the packet belongs to something that this node opened.
func (f *Filter) answers(p *packet, flow flowKey, now time.Duration) bool {
	switch p.protocol {
	case admission.RuleTCP:
		return !p.opening() && f.tcp[p.family].has(flow, now)
	case admission.RuleUDP:
		return f.udp[p.family].has(flow, now)
	case admission.RuleEcho:
		return p.message == messageReply && f.echo[p.family].has(echoKey{p.dst, p.src, p.id, p.sequence}, now)
	}
	return false
}

func (f *Filter) outbound(p *packet, now time.Duration) bool {
	if _, ok := f.rules.self[p.src]; !ok {
		return false
	}
	if p.protocol == admission.RuleUDP && p.sport == f.ownPort && f.ownPort != 0 {
		return false
	}
	if _, ok := f.rules.peer[p.dst]; !ok {
		return f.rules.routed(p.src, p.dst, p.protocol, p.dport) && f.opens(p, now)
	}
	out, served := pair{p.src, p.dst}, pair{p.dst, p.src}
	switch p.protocol {
	case admission.RuleTCP:
		return !p.opening() && allows(f.rules.tcpIn, served, p.sport) || allows(f.rules.tcpOut, out, p.dport) && f.opens(p, now)
	case admission.RuleUDP:
		return allows(f.rules.udpIn, served, p.sport) || allows(f.rules.udpOut, out, p.dport) && f.opens(p, now)
	case admission.RuleEcho:
		if p.message == messageReply {
			_, ok := f.rules.echoIn[served]
			return ok
		}
		_, ok := f.rules.echoOut[out]
		return ok && f.opens(p, now)
	}
	return false
}

// opens records a permitted packet of this node, so that its answer may come
// back. It fails when the table is full and does not know the connection.
func (f *Filter) opens(p *packet, now time.Duration) bool {
	flow := flowKey{p.src, p.dst, p.sport, p.dport}
	switch p.protocol {
	case admission.RuleTCP:
		flows, closed := f.tcp[p.family], f.fin[p.family]
		if p.opening() {
			closed.remove(flow)
		}
		if p.flags&(flagFIN|flagRST) != 0 {
			closed.set(flow, now, shortTimeout)
		}
		timeout := flowTimeout
		if p.opening() || closed.has(flow, now) {
			timeout = shortTimeout
		}
		return flows.set(flow, now, timeout)
	case admission.RuleUDP:
		return f.udp[p.family].set(flow, now, shortTimeout)
	case admission.RuleEcho:
		if p.message != messageRequest {
			return false
		}
		key := echoKey{p.src, p.dst, p.id, p.sequence}
		live := f.echo[p.family]
		// Repeating a request does not extend its time (ADR-056).
		return live.has(key, now) || live.set(key, now, liveTimeout)
	}
	return false
}

// table is a bounded set whose entries expire.
type table[K comparable] struct {
	limit   int
	entries map[K]time.Duration
	swept   time.Duration
}

func newTable[K comparable](limit int) *table[K] {
	return &table[K]{limit: limit, entries: map[K]time.Duration{}}
}

func (t *table[K]) clear() { t.entries = map[K]time.Duration{} }

func (t *table[K]) remove(key K) { delete(t.entries, key) }

func (t *table[K]) has(key K, now time.Duration) bool {
	until, ok := t.entries[key]
	return ok && now < until
}

func (t *table[K]) set(key K, now, timeout time.Duration) bool {
	if _, known := t.entries[key]; !known && len(t.entries) >= t.limit {
		// A sweep reads the whole table. Its pace is bounded, so that new
		// connections against a full table do not slow down the others.
		if now-t.swept < sweepEvery {
			return false
		}
		t.swept = now
		for k, until := range t.entries {
			if until <= now {
				delete(t.entries, k)
			}
		}
		if len(t.entries) >= t.limit {
			return false
		}
	}
	t.entries[key] = now + timeout
	return true
}
