package dns

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/dnsconf"
	"golang.org/x/net/dns/dnsmessage"
)

type hostEntry struct {
	fqdn dnsmessage.Name
	v4   []netip.Addr
	v6   []netip.Addr
}

type splitRoute struct {
	labels  []string
	servers []netip.AddrPort
}

// table is an immutable snapshot swapped atomically on Set.
type table struct {
	gen uint64

	baseLabels    []string
	networkLabel  string
	apexNetLabels []string
	soaName       dnsmessage.Name
	soaMBox       dnsmessage.Name
	hasInternal   bool

	overlay  []netip.Prefix
	hosts    map[string]hostEntry
	revHosts map[netip.Addr][]dnsmessage.Name
	routes   []splitRoute // sorted by len(labels) descending for longest-suffix match
}

func emptyTable(gen uint64) *table {
	return &table{
		gen:     gen,
		soaName: dnsmessage.MustNewName("internal."),
		soaMBox: dnsmessage.MustNewName("hostmaster.internal."),
	}
}

func compileConfig(cfg *Config) *table {
	if cfg == nil {
		return emptyTable(0)
	}
	t := &table{
		hosts:    make(map[string]hostEntry),
		revHosts: make(map[netip.Addr][]dnsmessage.Name),
	}

	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.BaseDomain), "."))
	if base != "" {
		labels := strings.Split(base, ".")
		validBase := true
		for _, l := range labels {
			if len(l) == 0 || len(l) > maxLabelBytes {
				validBase = false
				break
			}
		}
		if validBase {
			soaName, err1 := dnsmessage.NewName(base + ".")
			soaMBox, err2 := dnsmessage.NewName("hostmaster." + base + ".")
			if err1 == nil && err2 == nil {
				t.baseLabels = labels
				t.soaName = soaName
				t.soaMBox = soaMBox
				t.hasInternal = true
			}
		}
	}
	if !t.hasInternal {
		t.soaName = dnsmessage.MustNewName("internal.")
		t.soaMBox = dnsmessage.MustNewName("hostmaster.internal.")
	}

	netName := strings.TrimSpace(cfg.NetworkName)
	if t.hasInternal && dnsconf.ValidLabel(netName) {
		t.networkLabel = netName
		t.apexNetLabels = make([]string, 0, len(t.baseLabels)+1)
		t.apexNetLabels = append(t.apexNetLabels, netName)
		t.apexNetLabels = append(t.apexNetLabels, t.baseLabels...)
	}

	for _, p := range cfg.Overlay {
		if !p.IsValid() || p.Addr().Is4In6() {
			continue
		}
		t.overlay = append(t.overlay, p.Masked())
	}

	if t.networkLabel != "" {
		for _, h := range cfg.Hosts {
			// Invalid labels get no DNS name and are never rewritten (ADR-209).
			if !dnsconf.ValidLabel(h.Name) {
				continue
			}
			fqdnStr := h.Name + "." + t.networkLabel + "." + base + "."
			fqdn, err := dnsmessage.NewName(fqdnStr)
			if err != nil {
				continue
			}
			entry := t.hosts[h.Name]
			entry.fqdn = fqdn
			for _, rawAddr := range h.Addrs {
				addr := rawAddr.Unmap()
				if !addr.IsValid() || addr.Zone() != "" {
					continue
				}
				if addr.Is4() {
					if !slices.Contains(entry.v4, addr) {
						entry.v4 = append(entry.v4, addr)
					}
				} else if addr.Is6() {
					if !slices.Contains(entry.v6, addr) {
						entry.v6 = append(entry.v6, addr)
					}
				}
				if !slices.Contains(t.revHosts[addr], fqdn) {
					t.revHosts[addr] = append(t.revHosts[addr], fqdn)
				}
			}
			t.hosts[h.Name] = entry
		}
	}

	for _, r := range cfg.Routes {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Domain), "."))
		if d == "" {
			continue
		}
		labels := strings.Split(d, ".")
		validDomain := true
		for _, l := range labels {
			if len(l) == 0 || len(l) > maxLabelBytes {
				validDomain = false
				break
			}
		}
		if !validDomain {
			continue
		}
		servers := make([]netip.AddrPort, 0, len(r.Servers))
		for _, s := range r.Servers {
			ap, ok := parseServerAddr(s)
			if !ok {
				continue
			}
			servers = append(servers, ap)
		}
		if len(servers) == 0 {
			continue
		}
		t.routes = append(t.routes, splitRoute{labels: labels, servers: servers})
	}
	slices.SortStableFunc(t.routes, func(a, b splitRoute) int {
		if len(a.labels) != len(b.labels) {
			return len(b.labels) - len(a.labels)
		}
		return 0
	})
	return t
}

func parseServerAddr(s string) (netip.AddrPort, bool) {
	if len(s) > dnsconf.MaxServerBytes {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil {
			return netip.AddrPort{}, false
		}
		ap = netip.AddrPortFrom(addr, dnsconf.DefaultPort)
	}
	addr := ap.Addr().Unmap()
	if !ap.IsValid() || ap.Port() == 0 || addr.Zone() != "" || !addr.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, ap.Port()), true
}

func (t *table) resolveLocal(q parsedQuery) ([]byte, bool) {
	if t.hasInternal && hasSuffixLabels(q.labels, t.baseLabels) {
		return t.resolveInternal(q), true
	}
	if addr, exact, inside := t.matchOverlayReverse(q.labels); inside {
		return t.resolveReverse(q, addr, exact), true
	}
	return nil, false
}

func (t *table) resolveInternal(q parsedQuery) []byte {
	// Empty non-terminals base and network.base return NOERROR with no records.
	if slices.Equal(q.labels, t.baseLabels) {
		return buildEmptyNoError(q, true)
	}
	if t.networkLabel != "" && slices.Equal(q.labels, t.apexNetLabels) {
		return buildEmptyNoError(q, true)
	}
	// Only node.network.base names of Hosts exist.
	if t.networkLabel != "" && len(q.labels) == len(t.apexNetLabels)+1 && hasSuffixLabels(q.labels, t.apexNetLabels) {
		if entry, ok := t.hosts[q.labels[0]]; ok {
			switch q.question.Type {
			case dnsmessage.TypeA:
				if len(entry.v4) == 0 {
					return t.buildSOAResponse(q, dnsmessage.RCodeSuccess)
				}
				return buildAResponse(q, entry.v4)
			case dnsmessage.TypeAAAA:
				if len(entry.v6) == 0 {
					return t.buildSOAResponse(q, dnsmessage.RCodeSuccess)
				}
				return buildAAAAResponse(q, entry.v6)
			default:
				return t.buildSOAResponse(q, dnsmessage.RCodeSuccess)
			}
		}
	}
	// Hidden, expired, removed, foreign, and missing names share this exact path (AB-12).
	return t.buildSOAResponse(q, dnsmessage.RCodeNameError)
}

func (t *table) resolveReverse(q parsedQuery, addr netip.Addr, exact bool) []byte {
	if exact {
		if names, ok := t.revHosts[addr]; ok && len(names) > 0 {
			if q.question.Type == dnsmessage.TypePTR {
				return buildPTRResponse(q, names)
			}
			return t.buildSOAResponse(q, dnsmessage.RCodeSuccess)
		}
	}
	return t.buildSOAResponse(q, dnsmessage.RCodeNameError)
}

func (t *table) matchRoute(labels []string) (splitRoute, bool) {
	for _, r := range t.routes {
		if hasSuffixLabels(labels, r.labels) {
			return r, true
		}
	}
	return splitRoute{}, false
}

func (t *table) matchOverlayReverse(labels []string) (addr netip.Addr, exact bool, inside bool) {
	if len(t.overlay) == 0 {
		return netip.Addr{}, false, false
	}
	n := len(labels)
	if n > 2 && labels[n-1] == "arpa" && labels[n-2] == "in-addr" {
		return t.matchIPv4Reverse(labels[:n-2])
	}
	if n > 2 && labels[n-1] == "arpa" && labels[n-2] == "ip6" {
		return t.matchIPv6Reverse(labels[:n-2])
	}
	return netip.Addr{}, false, false
}

func (t *table) matchIPv4Reverse(rev []string) (netip.Addr, bool, bool) {
	var b [4]byte
	inside := false
	parsed := 0
	for i := len(rev) - 1; i >= 0 && parsed < 4; i-- {
		octet, ok := parseOctet(rev[i])
		if !ok {
			break
		}
		b[parsed] = octet
		parsed++
		prefix := netip.PrefixFrom(netip.AddrFrom4(b), parsed*8)
		if t.prefixInsideOverlay(prefix) {
			inside = true
		}
	}
	if !inside {
		return netip.Addr{}, false, false
	}
	if parsed == 4 && len(rev) == 4 {
		return netip.AddrFrom4(b), true, true
	}
	return netip.Addr{}, false, true
}

func (t *table) matchIPv6Reverse(rev []string) (netip.Addr, bool, bool) {
	var b [16]byte
	inside := false
	parsed := 0
	for i := len(rev) - 1; i >= 0 && parsed < 32; i-- {
		nibble, ok := parseHexNibble(rev[i])
		if !ok {
			break
		}
		if parsed%2 == 0 {
			b[parsed/2] |= nibble << 4
		} else {
			b[parsed/2] |= nibble
		}
		parsed++
		prefix := netip.PrefixFrom(netip.AddrFrom16(b), parsed*4)
		if t.prefixInsideOverlay(prefix) {
			inside = true
		}
	}
	if !inside {
		return netip.Addr{}, false, false
	}
	if parsed == 32 && len(rev) == 32 {
		return netip.AddrFrom16(b), true, true
	}
	return netip.Addr{}, false, true
}

func (t *table) prefixInsideOverlay(q netip.Prefix) bool {
	for _, p := range t.overlay {
		if p.Addr().Is4() == q.Addr().Is4() && p.Bits() <= q.Bits() && p.Contains(q.Addr()) {
			return true
		}
	}
	return false
}

func parseOctet(s string) (byte, bool) {
	if len(s) == 0 || len(s) > 3 {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	val := 0
	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		val = val*10 + int(c-'0')
	}
	if val > 255 {
		return 0, false
	}
	return byte(val), true
}

func parseHexNibble(s string) (byte, bool) {
	if len(s) != 1 {
		return 0, false
	}
	c := s[0]
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

func hasSuffixLabels(name, suffix []string) bool {
	if len(suffix) == 0 || len(name) < len(suffix) {
		return false
	}
	offset := len(name) - len(suffix)
	for i := range suffix {
		if name[offset+i] != suffix[i] {
			return false
		}
	}
	return true
}

// buildSOAResponse omits name compression so hidden and missing NXDOMAIN replies
// stay byte-identical apart from ID and question (AB-12).
func (t *table) buildSOAResponse(q parsedQuery, rcode dnsmessage.RCode) []byte {
	hdr := responseHeader(q, rcode, true)
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q.question); err != nil {
		return nil
	}
	if err := b.StartAuthorities(); err != nil {
		return nil
	}
	soaHdr := dnsmessage.ResourceHeader{
		Name:  t.soaName,
		Type:  dnsmessage.TypeSOA,
		Class: dnsmessage.ClassINET,
		TTL:   internalTTL,
	}
	soa := dnsmessage.SOAResource{
		NS:      t.soaName,
		MBox:    t.soaMBox,
		Serial:  1,
		Refresh: 300,
		Retry:   60,
		Expire:  600,
		MinTTL:  internalTTL,
	}
	if err := b.SOAResource(soaHdr, soa); err != nil {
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

func buildEmptyNoError(q parsedQuery, authoritative bool) []byte {
	hdr := responseHeader(q, dnsmessage.RCodeSuccess, authoritative)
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

func buildAResponse(q parsedQuery, addrs []netip.Addr) []byte {
	hdr := responseHeader(q, dnsmessage.RCodeSuccess, true)
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q.question); err != nil {
		return nil
	}
	if err := b.StartAnswers(); err != nil {
		return nil
	}
	for _, a := range addrs {
		rh := dnsmessage.ResourceHeader{
			Name:  q.question.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   internalTTL,
		}
		if err := b.AResource(rh, dnsmessage.AResource{A: a.As4()}); err != nil {
			return nil
		}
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

func buildAAAAResponse(q parsedQuery, addrs []netip.Addr) []byte {
	hdr := responseHeader(q, dnsmessage.RCodeSuccess, true)
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q.question); err != nil {
		return nil
	}
	if err := b.StartAnswers(); err != nil {
		return nil
	}
	for _, a := range addrs {
		rh := dnsmessage.ResourceHeader{
			Name:  q.question.Name,
			Type:  dnsmessage.TypeAAAA,
			Class: dnsmessage.ClassINET,
			TTL:   internalTTL,
		}
		if err := b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: a.As16()}); err != nil {
			return nil
		}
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

func buildPTRResponse(q parsedQuery, names []dnsmessage.Name) []byte {
	hdr := responseHeader(q, dnsmessage.RCodeSuccess, true)
	b := dnsmessage.NewBuilder(nil, hdr)
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q.question); err != nil {
		return nil
	}
	if err := b.StartAnswers(); err != nil {
		return nil
	}
	for _, name := range names {
		rh := dnsmessage.ResourceHeader{
			Name:  q.question.Name,
			Type:  dnsmessage.TypePTR,
			Class: dnsmessage.ClassINET,
			TTL:   internalTTL,
		}
		if err := b.PTRResource(rh, dnsmessage.PTRResource{PTR: name}); err != nil {
			return nil
		}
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
