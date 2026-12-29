// Package filter renders, executes, and reads back the agent-owned Linux
// inet nftables packet filter (ADR-042, ADR-043, ADR-055, ADR-056, ADR-204).
package filter

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

const (
	// DefaultTableName is the production agent-owned inet nftables table (ADR-055).
	DefaultTableName = "zedhub_filter"

	// DefaultTransactionTimeout is the initial nft subprocess deadline (ADR-055).
	DefaultTransactionTimeout = 5 * time.Second

	// MaxGateTimeout is the ADR-045 24-hour offline lease ceiling for gate_open.
	MaxGateTimeout = 24 * time.Hour

	// LiveSetMaxEntriesPerFamily is the ADR-056 live4/live6 ceiling (initial value).
	LiveSetMaxEntriesPerFamily = 2048

	// LiveSetTimeoutSeconds is the non-refreshing live-request timeout (ADR-056).
	LiveSetTimeoutSeconds = 5

	// LiveSetGCIntervalSeconds is the live-set garbage-collection interval (ADR-056).
	LiveSetGCIntervalSeconds = 1

	// MaxServicePermissions bounds each TCP or UDP permission set: 49 peers with
	// at most one rule for a family and protocol, 64 port ranges each (ADR-202).
	MaxServicePermissions = 49 * 64

	// FlowSetMaxEntries bounds each flow set (ADR-204, initial value).
	FlowSetMaxEntries = 32768

	// TCPFlowTimeoutSeconds keeps an established connection that is silent. It is
	// the minimum of RFC 5382 REQ-5 (ADR-204).
	TCPFlowTimeoutSeconds = 7440

	// ShortFlowTimeoutSeconds covers UDP (RFC 4787 REQ-5), an unanswered SYN and
	// a connection that was closed (ADR-204).
	ShortFlowTimeoutSeconds = 120

	// FlowSetGCIntervalSeconds is how often expired flows are removed (ADR-204).
	FlowSetGCIntervalSeconds = 10

	// MaxTableNameBytes bounds nftables table identifiers.
	MaxTableNameBytes = 64

	// MaxInterfaceNameBytes matches Linux IFNAMSIZ - 1.
	MaxInterfaceNameBytes = 15

	// MaxNFTReadbackBytes bounds nft -j readback output (AB-04).
	// The table is listed without elements and each set alone, so a full set of
	// 3,136 IPv6 permissions, about 0.5 MiB, is the largest output (ADR-204).
	MaxNFTReadbackBytes = 1 << 20
)

var (
	// ErrUnsupportedPlatform reports that nftables filtering is Linux-only in P1.
	ErrUnsupportedPlatform = errors.New("nftables packet filter is unsupported on this operating system")
	// ErrInvalidIdentifier reports an invalid interface or nftables table name.
	ErrInvalidIdentifier = errors.New("filter: invalid nftables identifier")
	// ErrOwnershipCollision reports an existing nftables table whose ownership or schema is unverified (ADR-055).
	ErrOwnershipCollision = errors.New("filter: nftables table ownership collision")
	// ErrTransactionFailed reports a failed nft -f transaction.
	ErrTransactionFailed = errors.New("filter: nftables transaction failed")
	// ErrTransactionUnknownOutcome reports a timed-out or interrupted nft transaction (ADR-055).
	ErrTransactionUnknownOutcome = errors.New("filter: nftables transaction outcome unknown")
	// ErrReadbackMismatch reports kernel nftables state diverging from the verified plan.
	ErrReadbackMismatch = errors.New("filter: nftables readback verification mismatch")
	// ErrUnsupportedNFTVersion reports that only nftables 1.1.6 is supported (ADR-100).
	ErrUnsupportedNFTVersion = errors.New("filter: unsupported nftables version; require 1.1.6")
	// ErrNFTVersionProbeFailed reports a sanitized failure to read the nftables version.
	ErrNFTVersionProbeFailed = errors.New("filter: nftables version probe failed")
)

// ValidateTableName ensures the table name is a safe nftables identifier.
func ValidateTableName(name string) error {
	if len(name) == 0 || len(name) > MaxTableNameBytes {
		return fmt.Errorf("%w: table name length", ErrInvalidIdentifier)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return fmt.Errorf("%w: table name must start with ASCII letter", ErrInvalidIdentifier)
		}
		if !isAlpha && !isDigit && c != '_' && c != '-' {
			return fmt.Errorf("%w: invalid character in table name", ErrInvalidIdentifier)
		}
	}
	return nil
}

// ValidateInterfaceName ensures the tunnel interface name is a safe Linux
// interface identifier with no wildcards or nft syntax characters.
func ValidateInterfaceName(ifname string) error {
	if len(ifname) == 0 || len(ifname) > MaxInterfaceNameBytes {
		return fmt.Errorf("%w: interface name length", ErrInvalidIdentifier)
	}
	for i := 0; i < len(ifname); i++ {
		c := ifname[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' && c != '-' {
			return fmt.Errorf("%w: invalid character in interface name", ErrInvalidIdentifier)
		}
	}
	return nil
}

// RenderCreateClosedTable generates one atomic nft -f transaction that creates
// the agent-owned inet table with all ADR-055/056 chains and sets, leaving
// gate_open empty (closed).
func RenderCreateClosedTable(tableName, ifname string) (string, error) {
	if err := ValidateTableName(tableName); err != nil {
		return "", err
	}
	if err := ValidateInterfaceName(ifname); err != nil {
		return "", err
	}

	// P1-09 section 10 / AB-11: reading the final echo field requires all eight
	// header bytes. The unsigned >= 0 predicate admits every valid sequence.
	// The last field of the TCP and UDP header is read for the same reason, before
	// a packet reaches a rule that looks only at its ports (ADR-204).
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", tableName)
	b.WriteString(`  set gate_open {
    type ifname
    flags timeout
    size 1
  }
  set self4 {
    type ipv4_addr
    size 1
  }
  set self6 {
    type ipv6_addr
    size 1
  }
  set peer4 {
    type ipv4_addr
    size 49
  }
  set peer6 {
    type ipv6_addr
    size 49
  }
  set grant_in4 {
    type ipv4_addr . ipv4_addr
    size 49
  }
  set grant_in6 {
    type ipv6_addr . ipv6_addr
    size 49
  }
  set grant_out4 {
    type ipv4_addr . ipv4_addr
    size 49
  }
  set grant_out6 {
    type ipv6_addr . ipv6_addr
    size 49
  }
  set live4 {
    typeof ip saddr . ip daddr . icmp id . icmp sequence
    flags dynamic,timeout
    timeout 5s
    gc-interval 1s
    size 2048
  }
  set live6 {
    typeof ip6 saddr . ip6 daddr . icmpv6 id . icmpv6 sequence
    flags dynamic,timeout
    timeout 5s
    gc-interval 1s
    size 2048
  }
`)
	writeServiceSets(&b)
	writeRouteSets(&b)
	writeExitSets(&b)
	b.WriteString(`  chain gate {
    iifname @gate_open return
    oifname @gate_open return
    counter drop
  }
  chain echo_in {
    ip protocol icmp icmp type echo-request icmp code 0 icmp sequence >= 0 ip saddr . ip daddr @grant_in4 counter accept
    ip protocol icmp icmp type echo-reply icmp code 0 ip daddr . ip saddr . icmp id . icmp sequence @live4 counter accept
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request icmpv6 code 0 icmpv6 sequence >= 0 ip6 saddr . ip6 daddr @grant_in6 counter accept
    ip6 nexthdr ipv6-icmp icmpv6 type echo-reply icmpv6 code 0 ip6 daddr . ip6 saddr . icmpv6 id . icmpv6 sequence @live6 counter accept
    counter drop
  }
  chain echo_out {
    ip protocol icmp icmp type echo-request icmp code 0 ip saddr . ip daddr @grant_out4 add @live4 { ip saddr . ip daddr . icmp id . icmp sequence }
    ip protocol icmp icmp type echo-request icmp code 0 ip saddr . ip daddr @grant_out4 ip saddr . ip daddr . icmp id . icmp sequence @live4 counter accept
    ip protocol icmp icmp type echo-reply icmp code 0 icmp sequence >= 0 ip daddr . ip saddr @grant_in4 counter accept
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request icmpv6 code 0 ip6 saddr . ip6 daddr @grant_out6 add @live6 { ip6 saddr . ip6 daddr . icmpv6 id . icmpv6 sequence }
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request icmpv6 code 0 ip6 saddr . ip6 daddr @grant_out6 ip6 saddr . ip6 daddr . icmpv6 id . icmpv6 sequence @live6 counter accept
    ip6 nexthdr ipv6-icmp icmpv6 type echo-reply icmpv6 code 0 icmpv6 sequence >= 0 ip6 daddr . ip6 saddr @grant_in6 counter accept
    counter drop
  }
`)
	writeServiceChains(&b)
	writeRouteChains(&b, ifname)
	fmt.Fprintf(&b, `  chain pre_frag {
    type filter hook prerouting priority -450; policy accept;
    iifname != %q accept
    jump gate
    meta nfproto ipv4 ip frag-off & 0x3fff != 0 counter drop
    meta nfproto ipv4 ip hdrlength != 5 counter drop
    meta nfproto ipv6 ip6 nexthdr != { tcp, udp, ipv6-icmp } counter drop
    meta nfproto != { ipv4, ipv6 } counter drop
  }
  chain out_frag {
    type filter hook output priority -450; policy accept;
    oifname != %q accept
    jump gate
    meta nfproto ipv4 ip frag-off & 0x3fff != 0 counter drop
    meta nfproto ipv4 ip hdrlength != 5 counter drop
    meta nfproto ipv6 ip6 nexthdr != { tcp, udp, ipv6-icmp } counter drop
    meta nfproto != { ipv4, ipv6 } counter drop
  }
  chain in_filter {
    type filter hook input priority -10; policy accept;
    iifname != %q accept
    jump gate
    meta nfproto ipv4 ip frag-off & 0x3fff != 0 counter drop
    meta nfproto ipv4 ip hdrlength != 5 counter drop
    meta nfproto ipv4 ip saddr @peer4 ip daddr @self4 ip protocol tcp tcp urgptr >= 0 jump tcp_in
    meta nfproto ipv4 ip saddr @peer4 ip daddr @self4 ip protocol udp udp checksum >= 0 jump udp_in
    meta nfproto ipv4 ip saddr @peer4 ip daddr @self4 jump echo_in
    meta nfproto ipv6 ip6 nexthdr != { tcp, udp, ipv6-icmp } counter drop
    meta nfproto ipv6 ip6 saddr @peer6 ip6 daddr @self6 ip6 nexthdr tcp tcp urgptr >= 0 jump tcp_in
    meta nfproto ipv6 ip6 saddr @peer6 ip6 daddr @self6 ip6 nexthdr udp udp checksum >= 0 jump udp_in
    meta nfproto ipv6 ip6 saddr @peer6 ip6 daddr @self6 jump echo_in
    ip daddr @self4 jump route_in
    ip6 daddr @self6 jump route_in
    counter drop
  }
  chain fwd_filter {
    type filter hook forward priority -10; policy accept;
    iifname %q jump fwd_in
    oifname %q jump fwd_out
  }
  chain out_filter {
    type filter hook output priority -10; policy accept;
    oifname != %q accept
    jump gate
    meta nfproto ipv4 ip frag-off & 0x3fff != 0 counter drop
    meta nfproto ipv4 ip hdrlength != 5 counter drop
    meta nfproto ipv4 ip saddr @self4 ip daddr @peer4 ip protocol tcp tcp urgptr >= 0 jump tcp_out
    meta nfproto ipv4 ip saddr @self4 ip daddr @peer4 ip protocol udp udp checksum >= 0 jump udp_out
    meta nfproto ipv4 ip saddr @self4 ip daddr @peer4 jump echo_out
    meta nfproto ipv6 ip6 nexthdr != { tcp, udp, ipv6-icmp } counter drop
    meta nfproto ipv6 ip6 saddr @self6 ip6 daddr @peer6 ip6 nexthdr tcp tcp urgptr >= 0 jump tcp_out
    meta nfproto ipv6 ip6 saddr @self6 ip6 daddr @peer6 ip6 nexthdr udp udp checksum >= 0 jump udp_out
    meta nfproto ipv6 ip6 saddr @self6 ip6 daddr @peer6 jump echo_out
    ip saddr @self4 jump route_out
    ip6 saddr @self6 jump route_out
    counter drop
  }
}
`, ifname, ifname, ifname, ifname, ifname, ifname)

	return b.String(), nil
}

// writeServiceSets writes the TCP and UDP permissions and the flows that this
// node opened (ADR-204).
func writeServiceSets(b *strings.Builder) {
	for _, set := range serviceSets(admission.FilterPolicy{}) {
		typ := "ipv4_addr"
		if !set.v4 {
			typ = "ipv6_addr"
		}
		fmt.Fprintf(b, "  set %s {\n    type %s . %s . inet_service\n    flags interval\n    size %d\n  }\n", set.name, typ, typ, MaxServicePermissions)
	}
	for _, name := range flowSetNames {
		typ := "ipv4_addr"
		if strings.HasSuffix(name, "6") {
			typ = "ipv6_addr"
		}
		fmt.Fprintf(b, "  set %s {\n    type %s . inet_service . %s . inet_service\n    flags dynamic,timeout\n    timeout %ds\n    gc-interval %ds\n    size %d\n  }\n",
			name, typ, typ, ShortFlowTimeoutSeconds, FlowSetGCIntervalSeconds, FlowSetMaxEntries)
	}
}

// writeServiceChains writes the TCP and UDP rules (ADR-204). A reply needs the
// permission in the direction of its connection on every packet, so a removed
// rule also ends open connections. Its entries stay until they expire: if the
// rule comes back first, a connection that this node had opened goes on. Only
// the node that opened a connection keeps state: a peer cannot fill the sets of
// this node.
func writeServiceChains(b *strings.Builder) {
	families := []struct{ ip, n string }{{"ip", "4"}, {"ip6", "6"}}
	// SYN without ACK opens a connection, whatever other flags it carries.
	const opening, notOpening = "tcp flags & (syn | ack) == syn", "tcp flags & (syn | ack) != syn"

	b.WriteString("  chain tcp_in {\n    tcp doff < 5 counter drop\n")
	for _, f := range families {
		fmt.Fprintf(b, "    %[1]s saddr . %[1]s daddr . tcp dport @tcp_in%[2]s counter accept\n", f.ip, f.n)
		fmt.Fprintf(b, "    %[3]s %[1]s daddr . %[1]s saddr . tcp sport @tcp_out%[2]s %[1]s daddr . tcp dport . %[1]s saddr . tcp sport @tcp_flow%[2]s counter accept\n", f.ip, f.n, notOpening)
	}
	b.WriteString("    counter drop\n  }\n  chain tcp_track {\n")
	for _, f := range families {
		flow := fmt.Sprintf("%[1]s saddr . tcp sport . %[1]s daddr . tcp dport", f.ip)
		fmt.Fprintf(b, "    %s delete @tcp_fin%s { %s }\n", opening, f.n, flow)
		fmt.Fprintf(b, "    %s update @tcp_flow%s { %s timeout %ds }\n", opening, f.n, flow, ShortFlowTimeoutSeconds)
		fmt.Fprintf(b, "    tcp flags & (fin | rst) != 0 update @tcp_fin%s { %s }\n", f.n, flow)
		fmt.Fprintf(b, "    %s %s @tcp_fin%s update @tcp_flow%s { %s timeout %ds }\n", notOpening, flow, f.n, f.n, flow, ShortFlowTimeoutSeconds)
		fmt.Fprintf(b, "    %s %s != @tcp_fin%s update @tcp_flow%s { %s timeout %ds }\n", notOpening, flow, f.n, f.n, flow, TCPFlowTimeoutSeconds)
		// A full set must refuse the connection, not open one without replies.
		fmt.Fprintf(b, "    %s @tcp_flow%s counter accept\n", flow, f.n)
	}
	b.WriteString("    counter drop\n  }\n  chain tcp_out {\n    tcp doff < 5 counter drop\n")
	for _, f := range families {
		fmt.Fprintf(b, "    %[3]s %[1]s daddr . %[1]s saddr . tcp sport @tcp_in%[2]s counter accept\n", f.ip, f.n, notOpening)
		fmt.Fprintf(b, "    %[1]s saddr . %[1]s daddr . tcp dport @tcp_out%[2]s jump tcp_track\n", f.ip, f.n)
	}
	b.WriteString("    counter drop\n  }\n  chain udp_in {\n    udp length < 8 counter drop\n")
	for _, f := range families {
		fmt.Fprintf(b, "    %[1]s saddr . %[1]s daddr . udp dport @udp_in%[2]s counter accept\n", f.ip, f.n)
		fmt.Fprintf(b, "    %[1]s daddr . %[1]s saddr . udp sport @udp_out%[2]s %[1]s daddr . udp dport . %[1]s saddr . udp sport @udp_flow%[2]s counter accept\n", f.ip, f.n)
	}
	b.WriteString("    counter drop\n  }\n  chain udp_track {\n")
	for _, f := range families {
		flow := fmt.Sprintf("%[1]s saddr . udp sport . %[1]s daddr . udp dport", f.ip)
		fmt.Fprintf(b, "    update @udp_flow%s { %s timeout %ds }\n", f.n, flow, ShortFlowTimeoutSeconds)
		fmt.Fprintf(b, "    %s @udp_flow%s counter accept\n", flow, f.n)
	}
	b.WriteString("    counter drop\n  }\n  chain udp_out {\n    udp length < 8 counter drop\n")
	for _, f := range families {
		fmt.Fprintf(b, "    %[1]s daddr . %[1]s saddr . udp sport @udp_in%[2]s counter accept\n", f.ip, f.n)
		fmt.Fprintf(b, "    %[1]s saddr . %[1]s daddr . udp dport @udp_out%[2]s jump udp_track\n", f.ip, f.n)
	}
	b.WriteString("    counter drop\n  }\n")
}

// RenderFlushGate generates the step-1 transaction flushing only gate_open.
func RenderFlushGate(tableName string) (string, error) {
	if err := ValidateTableName(tableName); err != nil {
		return "", err
	}
	return fmt.Sprintf("flush set inet %s gate_open\n", tableName), nil
}

// RenderFlushLiveSets generates a transaction flushing the echo requests and the
// flows that this node opened.
func RenderFlushLiveSets(tableName string) (string, error) {
	if err := ValidateTableName(tableName); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, name := range append([]string{"live4", "live6"}, flowSetNames...) {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, name)
	}
	return b.String(), nil
}

// RenderReplaceSets generates the step-2 atomic nft -f batch flushing static
// sets and live sets, then repopulating static sets while leaving gate_open empty.
// The TCP and UDP flows stay: their packets are checked against the new
// permissions, and a flush would cut allowed connections whenever any node of
// the network changes (ADR-204).
func RenderReplaceSets(tableName string, policy admission.FilterPolicy) (string, error) {
	if err := ValidateTableName(tableName); err != nil {
		return "", err
	}
	if len(policy.Self4) > 1 || len(policy.Self6) > 1 ||
		len(policy.Peer4) > 49 || len(policy.Peer6) > 49 ||
		len(policy.GrantIn4) > 49 || len(policy.GrantIn6) > 49 ||
		len(policy.GrantOut4) > 49 || len(policy.GrantOut6) > 49 {
		return "", fmt.Errorf("%w: policy set exceeds ADR-046/055 bounds", ErrTransactionFailed)
	}

	var b strings.Builder
	for _, setName := range []string{
		"self4", "self6", "peer4", "peer6",
		"grant_in4", "grant_in6", "grant_out4", "grant_out6",
		"live4", "live6",
	} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, setName)
	}
	for _, set := range serviceSets(policy) {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, set.name)
	}
	for _, set := range routeSets(policy) {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, set.name)
	}
	for _, name := range exitSetNames() {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, name)
	}

	if err := writeAddrElements(&b, tableName, "self4", policy.Self4, true); err != nil {
		return "", err
	}
	if err := writeAddrElements(&b, tableName, "self6", policy.Self6, false); err != nil {
		return "", err
	}
	if err := writeAddrElements(&b, tableName, "peer4", policy.Peer4, true); err != nil {
		return "", err
	}
	if err := writeAddrElements(&b, tableName, "peer6", policy.Peer6, false); err != nil {
		return "", err
	}
	if err := writePair4Elements(&b, tableName, "grant_in4", policy.GrantIn4); err != nil {
		return "", err
	}
	if err := writePair6Elements(&b, tableName, "grant_in6", policy.GrantIn6); err != nil {
		return "", err
	}
	if err := writePair4Elements(&b, tableName, "grant_out4", policy.GrantOut4); err != nil {
		return "", err
	}
	if err := writePair6Elements(&b, tableName, "grant_out6", policy.GrantOut6); err != nil {
		return "", err
	}
	for _, set := range serviceSets(policy) {
		if err := writeServiceElements(&b, tableName, set); err != nil {
			return "", err
		}
	}
	for _, set := range routeSets(policy) {
		if err := writeRouteElements(&b, tableName, set); err != nil {
			return "", err
		}
	}
	if err := writeExitElements(&b, tableName, policy); err != nil {
		return "", err
	}

	return b.String(), nil
}

// RenderOpenGate generates the step-5 transaction adding the timed singleton IF
// to gate_open. A non-positive ttl is rejected rather than opening untimed.
func RenderOpenGate(tableName, ifname string, ttl time.Duration) (string, error) {
	if err := ValidateTableName(tableName); err != nil {
		return "", err
	}
	if err := ValidateInterfaceName(ifname); err != nil {
		return "", err
	}
	if ttl < time.Millisecond {
		return "", fmt.Errorf("%w: non-positive gate timeout", ErrTransactionFailed)
	}
	if ttl > MaxGateTimeout {
		return "", fmt.Errorf("%w: gate timeout exceeds 24h ceiling", ErrTransactionFailed)
	}
	var timeoutLiteral string
	if ttl >= time.Second && ttl%time.Second == 0 {
		timeoutLiteral = fmt.Sprintf("%ds", int64(ttl/time.Second))
	} else {
		timeoutLiteral = fmt.Sprintf("%dms", ttl.Milliseconds())
	}
	return fmt.Sprintf(
		"flush set inet %s gate_open\nadd element inet %s gate_open { %q timeout %s }\n",
		tableName, tableName, ifname, timeoutLiteral,
	), nil
}

// RenderDeleteTable generates a transaction deleting only the owned inet table.
func RenderDeleteTable(tableName string) (string, error) {
	if err := ValidateTableName(tableName); err != nil {
		return "", err
	}
	return fmt.Sprintf("delete table inet %s\n", tableName), nil
}

func validFilterAddr(a netip.Addr, wantV4 bool) bool {
	return a.IsValid() && !a.Is4In6() && a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast() && a.Is4() == wantV4
}

func writeAddrElements(b *strings.Builder, tableName, setName string, addrs []netip.Addr, wantV4 bool) error {
	if len(addrs) == 0 {
		return nil
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	fmt.Fprintf(b, "add element inet %s %s { ", tableName, setName)
	for i, a := range addrs {
		if !validFilterAddr(a, wantV4) {
			return fmt.Errorf("%w: invalid address in %s", ErrTransactionFailed, setName)
		}
		if _, dup := seen[a]; dup {
			return fmt.Errorf("%w: duplicate address in %s", ErrTransactionFailed, setName)
		}
		seen[a] = struct{}{}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(a.String())
	}
	b.WriteString(" }\n")
	return nil
}

func writePair4Elements(b *strings.Builder, tableName, setName string, pairs []admission.AddressPair4) error {
	if len(pairs) == 0 {
		return nil
	}
	seen := make(map[admission.AddressPair4]struct{}, len(pairs))
	fmt.Fprintf(b, "add element inet %s %s { ", tableName, setName)
	for i, p := range pairs {
		if !validFilterAddr(p.Src, true) || !validFilterAddr(p.Dst, true) || p.Src == p.Dst {
			return fmt.Errorf("%w: invalid IPv4 pair in %s", ErrTransactionFailed, setName)
		}
		if _, dup := seen[p]; dup {
			return fmt.Errorf("%w: duplicate IPv4 pair in %s", ErrTransactionFailed, setName)
		}
		seen[p] = struct{}{}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(b, "%s . %s", p.Src.String(), p.Dst.String())
	}
	b.WriteString(" }\n")
	return nil
}

func writePair6Elements(b *strings.Builder, tableName, setName string, pairs []admission.AddressPair6) error {
	if len(pairs) == 0 {
		return nil
	}
	seen := make(map[admission.AddressPair6]struct{}, len(pairs))
	fmt.Fprintf(b, "add element inet %s %s { ", tableName, setName)
	for i, p := range pairs {
		if !validFilterAddr(p.Src, false) || !validFilterAddr(p.Dst, false) || p.Src == p.Dst {
			return fmt.Errorf("%w: invalid IPv6 pair in %s", ErrTransactionFailed, setName)
		}
		if _, dup := seen[p]; dup {
			return fmt.Errorf("%w: duplicate IPv6 pair in %s", ErrTransactionFailed, setName)
		}
		seen[p] = struct{}{}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(b, "%s . %s", p.Src.String(), p.Dst.String())
	}
	b.WriteString(" }\n")
	return nil
}

// serviceSet binds one permission set of the table to its part of the policy.
type serviceSet struct {
	name    string
	v4      bool
	entries []admission.ServicePermission
}

func serviceSets(p admission.FilterPolicy) []serviceSet {
	return []serviceSet{
		{"tcp_in4", true, p.TCPIn4}, {"tcp_in6", false, p.TCPIn6},
		{"tcp_out4", true, p.TCPOut4}, {"tcp_out6", false, p.TCPOut6},
		{"udp_in4", true, p.UDPIn4}, {"udp_in6", false, p.UDPIn6},
		{"udp_out4", true, p.UDPOut4}, {"udp_out6", false, p.UDPOut6},
	}
}

// flowSetNames are the sets that packets of this node fill.
var flowSetNames = []string{"tcp_flow4", "tcp_flow6", "tcp_fin4", "tcp_fin6", "udp_flow4", "udp_flow6"}

func compareService(a, b admission.ServicePermission) int {
	return cmp.Or(a.Src.Compare(b.Src), a.Dst.Compare(b.Dst), cmp.Compare(a.Ports.From, b.Ports.From))
}

// validServiceEntries refuses overlapping ranges, because the kernel would
// report them as a failed transaction or merge them.
func validServiceEntries(sorted []admission.ServicePermission, v4 bool) bool {
	for i, e := range sorted {
		if !validFilterAddr(e.Src, v4) || !validFilterAddr(e.Dst, v4) || e.Src == e.Dst || e.Ports.From == 0 || e.Ports.From > e.Ports.To {
			return false
		}
		if i > 0 && sorted[i-1].Src == e.Src && sorted[i-1].Dst == e.Dst && sorted[i-1].Ports.To >= e.Ports.From {
			return false
		}
	}
	return len(sorted) <= MaxServicePermissions
}

func writeServiceElements(b *strings.Builder, tableName string, set serviceSet) error {
	entries := slices.Clone(set.entries)
	slices.SortFunc(entries, compareService)
	if !validServiceEntries(entries, set.v4) {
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
		fmt.Fprintf(b, "%s . %s . %d", e.Src, e.Dst, e.Ports.From)
		if e.Ports.To != e.Ports.From {
			fmt.Fprintf(b, "-%d", e.Ports.To)
		}
	}
	b.WriteString(" }\n")
	return nil
}
