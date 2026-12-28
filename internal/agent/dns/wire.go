package dns

import (
	"encoding/binary"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

type parsedQuery struct {
	id           uint16
	opCode       dnsmessage.OpCode
	rd           bool
	question     dnsmessage.Question
	labels       []string
	canonicalKey string
	hasEDNS      bool
	maxUDPAnswer int
}

type wireInfo struct {
	labels      []string
	hasEDNS     bool
	ednsUDPSize int
	validEDNS   bool
}

// parseQuery enforces packet bounds before invoking dnsmessage (AB-04).
func parseQuery(raw []byte, isUDP bool) (parsedQuery, error) {
	if len(raw) < dnsHeaderLen {
		return parsedQuery{}, errMalformedMessage
	}
	if isUDP && len(raw) > maxEDNSUDPBytes {
		return parsedQuery{}, errMalformedMessage
	}
	if !isUDP && len(raw) > maxTCPMessageBytes {
		return parsedQuery{}, errMalformedMessage
	}

	info, err := validateWire(raw, true)
	if err != nil {
		return parsedQuery{}, err
	}
	if isUDP && len(raw) > maxUDPQueryBytes && !info.validEDNS {
		return parsedQuery{}, errMalformedMessage
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return parsedQuery{}, errMalformedMessage
	}
	if hdr.Response {
		return parsedQuery{}, errMalformedMessage
	}
	q, err := p.Question()
	if err != nil {
		return parsedQuery{}, errMalformedMessage
	}
	if err := p.SkipAllQuestions(); err != nil {
		return parsedQuery{}, errMalformedMessage
	}

	maxResp := maxUDPAnswerBytes
	if info.validEDNS {
		maxResp = info.ednsUDPSize
		if maxResp < maxUDPAnswerBytes {
			maxResp = maxUDPAnswerBytes
		}
		if maxResp > maxEDNSUDPBytes {
			maxResp = maxEDNSUDPBytes
		}
	}

	return parsedQuery{
		id:           hdr.ID,
		opCode:       hdr.OpCode,
		rd:           hdr.RecursionDesired,
		question:     q,
		labels:       info.labels,
		canonicalKey: strings.Join(info.labels, "."),
		hasEDNS:      info.validEDNS,
		maxUDPAnswer: maxResp,
	}, nil
}

// validateWire checks section counts, backward-only compression pointers, name
// bounds, and embedded RDATA names before any full unpack allocation (AB-04).
func validateWire(raw []byte, isQuery bool) (wireInfo, error) {
	var info wireInfo
	if len(raw) < dnsHeaderLen {
		return info, errMalformedMessage
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	isResp := flags&0x8000 != 0
	if isQuery && isResp {
		return info, errMalformedMessage
	}
	if !isQuery && !isResp {
		return info, errMalformedMessage
	}

	qd := int(binary.BigEndian.Uint16(raw[4:6]))
	an := int(binary.BigEndian.Uint16(raw[6:8]))
	ns := int(binary.BigEndian.Uint16(raw[8:10]))
	ar := int(binary.BigEndian.Uint16(raw[10:12]))

	if qd != 1 {
		return info, errMalformedMessage
	}
	if isQuery {
		if an != 0 || ns != 0 || ar > 1 {
			return info, errMalformedMessage
		}
	} else {
		if an > maxRRsPerSection || ns > maxRRsPerSection || ar > maxRRsPerSection || an+ns+ar > maxTotalRRs {
			return info, errMalformedMessage
		}
	}

	off := dnsHeaderLen
	next, labels, ok := skipName(raw, off, true)
	if !ok || next+4 > len(raw) {
		return info, errMalformedMessage
	}
	info.labels = labels
	off = next + 4

	totalRRs := an + ns + ar
	for range totalRRs {
		next, rrLabels, ok := skipName(raw, off, isQuery)
		if !ok || next+10 > len(raw) {
			return info, errMalformedMessage
		}
		rrType := dnsmessage.Type(binary.BigEndian.Uint16(raw[next : next+2]))
		rrClass := binary.BigEndian.Uint16(raw[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(raw[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(raw) {
			return info, errMalformedMessage
		}

		if isQuery {
			if rrType != dnsmessage.TypeOPT || len(rrLabels) != 0 {
				return info, errMalformedMessage
			}
			version := (rrTTL >> 16) & 0xFF
			if version == ednsVersion && validEDNSOptions(raw[rdataStart:rdataEnd]) {
				info.hasEDNS = true
				info.validEDNS = true
				info.ednsUDPSize = int(rrClass)
			}
		} else {
			if !validateRDataNames(raw, rrType, rdataStart, rdataEnd) {
				return info, errMalformedMessage
			}
		}
		off = rdataEnd
	}
	if off != len(raw) {
		return info, errMalformedMessage
	}
	return info, nil
}

func validEDNSOptions(rdata []byte) bool {
	off := 0
	for off < len(rdata) {
		if off+4 > len(rdata) {
			return false
		}
		optLen := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		if off+4+optLen > len(rdata) {
			return false
		}
		off += 4 + optLen
	}
	return true
}

func validateRDataNames(raw []byte, rrType dnsmessage.Type, start, end int) bool {
	switch rrType {
	case 2, 5, 12: // NS, CNAME, PTR
		next, _, ok := skipName(raw, start, false)
		return ok && next == end
	case 15: // MX
		if start+2 > end {
			return false
		}
		next, _, ok := skipName(raw, start+2, false)
		return ok && next == end
	case 6: // SOA
		next, _, ok := skipName(raw, start, false)
		if !ok || next > end {
			return false
		}
		next, _, ok = skipName(raw, next, false)
		return ok && next+20 == end
	default:
		return true
	}
}

func skipName(msg []byte, off int, collect bool) (nextOff int, labels []string, ok bool) {
	if off < 0 || off >= len(msg) {
		return 0, nil, false
	}
	cur := off
	jumped := false
	jumps := 0
	totalBytes := 0
	for {
		if cur >= len(msg) {
			return 0, nil, false
		}
		b := msg[cur]
		switch {
		case b == 0:
			if !jumped {
				nextOff = cur + 1
			}
			return nextOff, labels, true
		case b&0xC0 == 0xC0:
			if cur+1 >= len(msg) {
				return 0, nil, false
			}
			jumps++
			if jumps > maxCompressionJumps {
				return 0, nil, false
			}
			ptr := int(b&0x3F)<<8 | int(msg[cur+1])
			// Backward-only pointers prevent loops and forward jumps (P3-09 section 07).
			if ptr >= cur || ptr < dnsHeaderLen {
				return 0, nil, false
			}
			if !jumped {
				nextOff = cur + 2
				jumped = true
			}
			cur = ptr
		case b&0xC0 != 0:
			return 0, nil, false
		default:
			labelLen := int(b)
			if cur+1+labelLen > len(msg) {
				return 0, nil, false
			}
			if len(labels) >= maxLabels {
				return 0, nil, false
			}
			if totalBytes > 0 {
				totalBytes++
			}
			totalBytes += labelLen
			if totalBytes > maxNameBytes {
				return 0, nil, false
			}
			if collect {
				lb := make([]byte, labelLen)
				for i := range labelLen {
					c := msg[cur+1+i]
					if c >= 'A' && c <= 'Z' {
						c += 'a' - 'A'
					}
					lb[i] = c
				}
				labels = append(labels, string(lb))
			}
			cur += 1 + labelLen
		}
	}
}

func validateUpstreamAnswer(raw []byte, expectedID uint16, q dnsmessage.Question) (dnsmessage.Message, error) {
	if len(raw) < dnsHeaderLen {
		return dnsmessage.Message{}, errMalformedMessage
	}
	if len(raw) > maxUpstreamReadBytes {
		return dnsmessage.Message{}, errUpstreamOversized
	}
	if _, err := validateWire(raw, false); err != nil {
		return dnsmessage.Message{}, err
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return dnsmessage.Message{}, errMalformedMessage
	}
	if !msg.Response || msg.ID != expectedID || msg.OpCode != 0 {
		return dnsmessage.Message{}, errUpstreamMismatch
	}
	if len(msg.Questions) != 1 {
		return dnsmessage.Message{}, errUpstreamMismatch
	}
	gotQ := msg.Questions[0]
	if gotQ.Type != q.Type || gotQ.Class != q.Class || !equalNameCI(gotQ.Name, q.Name) {
		return dnsmessage.Message{}, errUpstreamMismatch
	}
	return msg, nil
}

func equalNameCI(a, b dnsmessage.Name) bool {
	if a.Length != b.Length {
		return false
	}
	for i := range a.Length {
		ca, cb := a.Data[i], b.Data[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func buildUpstreamQuery(id uint16, q dnsmessage.Question, rd bool) ([]byte, error) {
	hdr := dnsmessage.Header{
		ID:               id,
		RecursionDesired: rd,
	}
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := addOptionalEDNS(&b, true); err != nil {
		return nil, err
	}
	return b.Finish()
}

func rewriteAnswer(msg dnsmessage.Message, q parsedQuery, age uint32, maxTTL uint32, hasMaxTTL bool) []byte {
	out := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 q.id,
			Response:           true,
			OpCode:             0,
			Authoritative:      msg.Authoritative,
			Truncated:          msg.Truncated,
			RecursionDesired:   q.rd,
			RecursionAvailable: true,
			RCode:              msg.RCode,
		},
		Questions:   []dnsmessage.Question{q.question},
		Answers:     ageResources(msg.Answers, age, maxTTL, hasMaxTTL, false),
		Authorities: ageResources(msg.Authorities, age, maxTTL, hasMaxTTL, false),
		Additionals: ageResources(msg.Additionals, age, maxTTL, hasMaxTTL, true),
	}
	if q.hasEDNS {
		var optHdr dnsmessage.ResourceHeader
		if err := optHdr.SetEDNS0(maxEDNSUDPBytes, dnsmessage.RCodeSuccess, false); err == nil {
			out.Additionals = append(out.Additionals, dnsmessage.Resource{
				Header: optHdr,
				Body:   &dnsmessage.OPTResource{},
			})
		}
	}
	packed, err := out.Pack()
	if err != nil {
		return nil
	}
	return packed
}

func ageResources(in []dnsmessage.Resource, age uint32, maxTTL uint32, hasMaxTTL bool, dropOPT bool) []dnsmessage.Resource {
	if len(in) == 0 {
		return nil
	}
	out := make([]dnsmessage.Resource, 0, len(in))
	var remaining uint32
	if hasMaxTTL && maxTTL > age {
		remaining = maxTTL - age
	}
	for _, rr := range in {
		if rr.Header.Type == dnsmessage.TypeOPT {
			if dropOPT {
				continue
			}
			out = append(out, rr)
			continue
		}
		if rr.Header.TTL > age {
			rr.Header.TTL -= age
		} else {
			rr.Header.TTL = 0
		}
		if hasMaxTTL && rr.Header.TTL > remaining {
			rr.Header.TTL = remaining
		}
		out = append(out, rr)
	}
	return out
}

func responseHeader(q parsedQuery, rcode dnsmessage.RCode, authoritative bool) dnsmessage.Header {
	return dnsmessage.Header{
		ID:                 q.id,
		Response:           true,
		OpCode:             0,
		Authoritative:      authoritative,
		RecursionDesired:   q.rd,
		RecursionAvailable: true,
		RCode:              rcode,
	}
}

func addOptionalEDNS(b *dnsmessage.Builder, include bool) error {
	if !include {
		return nil
	}
	if err := b.StartAdditionals(); err != nil {
		return err
	}
	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(maxEDNSUDPBytes, dnsmessage.RCodeSuccess, false); err != nil {
		return err
	}
	return b.OPTResource(rh, dnsmessage.OPTResource{})
}

func buildErrorResponse(q parsedQuery, rcode dnsmessage.RCode, authoritative bool) []byte {
	hdr := responseHeader(q, rcode, authoritative)
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q.question); err != nil {
		return nil
	}
	if err := addOptionalEDNS(&b, q.hasEDNS); err != nil {
		return nil
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func buildTruncatedResponse(q parsedQuery) []byte {
	hdr := responseHeader(q, dnsmessage.RCodeSuccess, false)
	hdr.Truncated = true
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q.question); err != nil {
		return nil
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}
