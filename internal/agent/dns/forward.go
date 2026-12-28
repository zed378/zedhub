package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

func (s *Server) forward(ctx context.Context, tbl *table, gen uint64, q parsedQuery, servers []netip.AddrPort) []byte {
	if ctx == nil {
		ctx = context.Background()
	}
	self := s.Addr()
	candidates := make([]netip.AddrPort, 0, len(servers))
	for _, raw := range servers {
		if !raw.IsValid() || raw.Port() == 0 || raw.Addr().Zone() != "" {
			continue
		}
		ap := netip.AddrPortFrom(raw.Addr().Unmap(), raw.Port())
		if self.IsValid() && ap == self {
			s.emitObserve(ReasonUpstreamLoop)
			continue
		}
		candidates = append(candidates, ap)
	}
	if len(candidates) == 0 {
		s.emitObserve(ReasonUpstreamFailed)
		return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
	}

	key := cacheKey{
		name:   q.canonicalKey,
		qType:  q.question.Type,
		qClass: q.question.Class,
		rd:     q.rd,
	}
	if cached, age, maxTTL, ok := s.cache.get(gen, key, s.now()); ok {
		var msg dnsmessage.Message
		if err := msg.Unpack(cached); err == nil {
			if out := rewriteAnswer(msg, q, age, maxTTL, true); out != nil {
				return out
			}
		}
	}

	if !s.upstreamLimiter.allow(s.now()) {
		s.emitObserve(ReasonRateLimited)
		return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
	}
	select {
	case s.upstreamSem <- struct{}{}:
	default:
		s.emitObserve(ReasonRateLimited)
		return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
	}
	defer func() { <-s.upstreamSem }()

	for try := range maxUpstreamTries {
		if ctx.Err() != nil {
			break
		}
		server := candidates[try%len(candidates)]
		upID, err := randomQueryID()
		if err != nil {
			s.emitObserve(ReasonUpstreamFailed)
			return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
		}
		queryWire, err := buildUpstreamQuery(upID, q.question, q.rd)
		if err != nil {
			return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
		}
		tryCtx, cancel := context.WithTimeout(ctx, upstreamTryTimeout)
		raw, msg, err := s.exchange(tryCtx, server, upID, q.question, queryWire)
		cancel()
		if err != nil {
			continue
		}
		if ttl := cacheTTL(msg); ttl > 0 {
			s.cache.put(gen, tbl, s.table.Load, key, raw, ttl, s.now())
		}
		if out := rewriteAnswer(msg, q, 0, 0, false); out != nil {
			return out
		}
		return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
	}

	s.emitObserve(ReasonUpstreamFailed)
	return buildErrorResponse(q, dnsmessage.RCodeServerFailure, false)
}

func (s *Server) exchange(ctx context.Context, server netip.AddrPort, upID uint16, q dnsmessage.Question, queryWire []byte) ([]byte, dnsmessage.Message, error) {
	raw, msg, err := exchangeUDP(ctx, server, upID, q, queryWire)
	if err != nil {
		return nil, dnsmessage.Message{}, err
	}
	if !msg.Truncated {
		return raw, msg, nil
	}
	// Repeat truncated UDP answers over TCP on the same server.
	raw, msg, err = exchangeTCP(ctx, server, upID, q, queryWire)
	if err != nil {
		return nil, dnsmessage.Message{}, err
	}
	if msg.Truncated {
		return nil, dnsmessage.Message{}, errMalformedMessage
	}
	return raw, msg, nil
}

func exchangeUDP(ctx context.Context, server netip.AddrPort, upID uint16, q dnsmessage.Question, queryWire []byte) ([]byte, dnsmessage.Message, error) {
	var d net.Dialer
	// Dial creates a fresh connected UDP socket with a new source port per query.
	conn, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return nil, dnsmessage.Message{}, err
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return nil, dnsmessage.Message{}, err
		}
	}
	if _, err := conn.Write(queryWire); err != nil {
		return nil, dnsmessage.Message{}, err
	}
	buf := make([]byte, maxUpstreamReadBytes+1)
	// A forged or late packet must not end the wait for the real answer (AB-17).
	for range maxUpstreamPackets {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, dnsmessage.Message{}, err
		}
		if n > maxUpstreamReadBytes {
			continue
		}
		if msg, err := validateUpstreamAnswer(buf[:n], upID, q); err == nil {
			return buf[:n], msg, nil
		}
	}
	return nil, dnsmessage.Message{}, errUpstreamMismatch
}

func exchangeTCP(ctx context.Context, server netip.AddrPort, upID uint16, q dnsmessage.Question, queryWire []byte) ([]byte, dnsmessage.Message, error) {
	if len(queryWire) > maxTCPMessageBytes {
		return nil, dnsmessage.Message{}, errUpstreamOversized
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", server.String())
	if err != nil {
		return nil, dnsmessage.Message{}, err
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return nil, dnsmessage.Message{}, err
		}
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(queryWire))) // #nosec G115 -- bounded above.
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, dnsmessage.Message{}, err
	}
	if _, err := conn.Write(queryWire); err != nil {
		return nil, dnsmessage.Message{}, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, dnsmessage.Message{}, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen < dnsHeaderLen || msgLen > maxUpstreamReadBytes {
		return nil, dnsmessage.Message{}, errUpstreamOversized
	}
	raw := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, dnsmessage.Message{}, err
	}
	msg, err := validateUpstreamAnswer(raw, upID, q)
	if err != nil {
		return nil, dnsmessage.Message{}, err
	}
	return raw, msg, nil
}

func randomQueryID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func cacheTTL(msg dnsmessage.Message) uint32 {
	if msg.Truncated {
		return 0
	}
	switch msg.RCode {
	case dnsmessage.RCodeSuccess:
		if len(msg.Answers) > 0 {
			minTTL, ok := minResourceTTL(msg.Answers, msg.Authorities, msg.Additionals)
			if !ok || minTTL == 0 {
				return 0
			}
			if minTTL > maxPositiveCacheTTL {
				return maxPositiveCacheTTL
			}
			return minTTL
		}
		return negativeCacheTTL(msg.Authorities)
	case dnsmessage.RCodeNameError:
		return negativeCacheTTL(msg.Authorities)
	default:
		return 0
	}
}

func negativeCacheTTL(authorities []dnsmessage.Resource) uint32 {
	var minTTL uint32
	found := false
	for _, rr := range authorities {
		if rr.Header.Type == dnsmessage.TypeOPT {
			continue
		}
		ttl := rr.Header.TTL
		if soa, ok := rr.Body.(*dnsmessage.SOAResource); ok && soa.MinTTL < ttl {
			ttl = soa.MinTTL
		}
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
	}
	if !found || minTTL == 0 {
		return 0
	}
	if minTTL > maxNegativeCacheTTL {
		return maxNegativeCacheTTL
	}
	return minTTL
}

func minResourceTTL(sections ...[]dnsmessage.Resource) (uint32, bool) {
	var minTTL uint32
	found := false
	for _, sec := range sections {
		for _, rr := range sec {
			if rr.Header.Type == dnsmessage.TypeOPT {
				continue
			}
			if !found || rr.Header.TTL < minTTL {
				minTTL = rr.Header.TTL
				found = true
			}
		}
	}
	return minTTL, found
}
