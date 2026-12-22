// Package ipam implements P1-04 controller-authoritative IP prefix validation,
// ULA /48 generation, local route overlap warnings, and deterministic lowest-free
// IPv4/IPv6 address allocation without reuse (ADR-031, ADR-077, ADR-078, ADR-079).
package ipam

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// MinIPv4PrefixBits is the widest eligible P1 IPv4 network prefix (ADR-077).
	MinIPv4PrefixBits = 16
	// MaxIPv4PrefixBits is the narrowest eligible P1 IPv4 network prefix (ADR-077).
	MaxIPv4PrefixBits = 26
	// IPv6FirstHostOffset is the lowest allocatable host offset inside a /48 ULA network (ADR-079).
	IPv6FirstHostOffset uint64 = 0x10000

	maxULAGenerationAttempts = 64
)

var (
	// ErrInvalidIPv4Prefix indicates an invalid or ineligible IPv4 network CIDR (ADR-077).
	ErrInvalidIPv4Prefix = errors.New("invalid IPv4 network prefix")
	// ErrInvalidIPv6Prefix indicates an invalid IPv6 ULA /48 prefix.
	ErrInvalidIPv6Prefix = errors.New("invalid IPv6 ULA prefix")
	// ErrPoolExhausted indicates the network IPv4 or IPv6 pool has no free address (ADR-031).
	ErrPoolExhausted = store.ErrPoolExhausted

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

	disallowedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
)

// IPv4PrefixInfo describes a validated P1 IPv4 network prefix and any CGNAT overlap advisory.
type IPv4PrefixInfo struct {
	Prefix        netip.Prefix
	Canonical     string
	OverlapsCGNAT bool
	Advisory      string
	HostCapacity  uint32
}

// ValidateIPv4Prefix validates an admin-supplied IPv4 network CIDR against ADR-077
// (/16 to /26 inclusive, canonical masked network address, no reserved/special-use ranges)
// and computes the R-06 100.64.0.0/10 overlap advisory.
func ValidateIPv4Prefix(cidr string) (IPv4PrefixInfo, error) {
	if cidr == "" || cidr != strings.TrimSpace(cidr) {
		return IPv4PrefixInfo{}, fmt.Errorf("%w: %w", store.ErrInvalidInput, ErrInvalidIPv4Prefix)
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return IPv4PrefixInfo{}, fmt.Errorf("%w: %w", store.ErrInvalidInput, ErrInvalidIPv4Prefix)
	}
	if !p.Addr().Is4() || p.Addr().Is4In6() {
		return IPv4PrefixInfo{}, fmt.Errorf("%w: %w: must be IPv4", store.ErrInvalidInput, ErrInvalidIPv4Prefix)
	}
	if p != p.Masked() {
		return IPv4PrefixInfo{}, fmt.Errorf("%w: %w: host bits must be zero", store.ErrInvalidInput, ErrInvalidIPv4Prefix)
	}
	bits := p.Bits()
	if bits < MinIPv4PrefixBits || bits > MaxIPv4PrefixBits {
		return IPv4PrefixInfo{}, fmt.Errorf("%w: %w: prefix length must be between /%d and /%d", store.ErrInvalidInput, ErrInvalidIPv4Prefix, MinIPv4PrefixBits, MaxIPv4PrefixBits)
	}
	for _, blocked := range disallowedIPv4Prefixes {
		if p.Overlaps(blocked) {
			return IPv4PrefixInfo{}, fmt.Errorf("%w: %w: overlaps reserved IPv4 range", store.ErrInvalidInput, ErrInvalidIPv4Prefix)
		}
	}

	hostBits := 32 - bits
	total := uint32(1) << hostBits
	// ADR-077: network and broadcast addresses are reserved; no gateway is reserved.
	capacity := total - 2

	info := IPv4PrefixInfo{
		Prefix:        p,
		Canonical:     p.String(),
		OverlapsCGNAT: p.Overlaps(cgnatPrefix),
		HostCapacity:  capacity,
	}
	if info.OverlapsCGNAT {
		info.Advisory = "advisory: prefix overlaps 100.64.0.0/10 (CGNAT shared space); ISP or other VPN routes may overlap"
	}
	return info, nil
}

// ValidateIPv6ULAPrefix validates a canonical IPv6 ULA /48 prefix inside fd00::/8.
func ValidateIPv6ULAPrefix(cidr string) (netip.Prefix, error) {
	if cidr == "" || cidr != strings.TrimSpace(cidr) {
		return netip.Prefix{}, fmt.Errorf("%w: %w", store.ErrInvalidInput, ErrInvalidIPv6Prefix)
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %w", store.ErrInvalidInput, ErrInvalidIPv6Prefix)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 48 || p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%w: %w: must be a canonical /48 IPv6 prefix", store.ErrInvalidInput, ErrInvalidIPv6Prefix)
	}
	b := p.Addr().As16()
	if b[0] != 0xfd {
		return netip.Prefix{}, fmt.Errorf("%w: %w: must be inside fd00::/8", store.ErrInvalidInput, ErrInvalidIPv6Prefix)
	}
	return p, nil
}

// GenerateULA48 generates a random IPv6 ULA /48 prefix (fd00::/8) that does not
// collide with any prefix in existing.
func GenerateULA48(existing []string) (string, error) {
	return GenerateULA48FromReader(rand.Reader, existing)
}

// GenerateULA48FromReader generates a random IPv6 ULA /48 prefix using r,
// retrying on collision against existing.
func GenerateULA48FromReader(r io.Reader, existing []string) (string, error) {
	used := make(map[netip.Prefix]struct{}, len(existing))
	for _, raw := range existing {
		p, err := netip.ParsePrefix(raw)
		if err == nil {
			used[p.Masked()] = struct{}{}
		}
	}

	var globalID [5]byte
	for attempt := 0; attempt < maxULAGenerationAttempts; attempt++ {
		if _, err := io.ReadFull(r, globalID[:]); err != nil {
			clear(globalID[:])
			return "", fmt.Errorf("generate ULA prefix: %w", store.ErrStorage)
		}
		var b [16]byte
		b[0] = 0xfd
		copy(b[1:6], globalID[:])
		p := netip.PrefixFrom(netip.AddrFrom16(b), 48)
		if _, exists := used[p]; !exists {
			clear(globalID[:])
			return p.String(), nil
		}
	}
	clear(globalID[:])
	return "", fmt.Errorf("%w: could not allocate unique ULA /48 prefix", store.ErrConflict)
}

// AllocateLowestFree implements store.IPAllocator for P1 transactional IPAM:
// it deterministically selects the lowest unallocated IPv4 host address (excluding
// network and broadcast per ADR-077) and the lowest unallocated IPv6 /128 address
// starting at host offset 0x10000 (<prefix>::1:0 per ADR-079). Removed nodes'
// addresses remain in usedIPv4/usedIPv6 and are never reused in P1 (ADR-031).
func AllocateLowestFree(ipv4Prefix, ipv6ULAPrefix string, usedIPv4 [][4]byte, usedIPv6 [][16]byte) ([4]byte, [16]byte, error) {
	info4, err := ValidateIPv4Prefix(ipv4Prefix)
	if err != nil {
		return [4]byte{}, [16]byte{}, err
	}
	p6, err := ValidateIPv6ULAPrefix(ipv6ULAPrefix)
	if err != nil {
		return [4]byte{}, [16]byte{}, err
	}

	used4Set := make(map[[4]byte]struct{}, len(usedIPv4))
	for _, a := range usedIPv4 {
		used4Set[a] = struct{}{}
	}
	used6Set := make(map[[16]byte]struct{}, len(usedIPv6))
	for _, a := range usedIPv6 {
		used6Set[a] = struct{}{}
	}

	ip4, err := allocateLowestIPv4(info4.Prefix, used4Set)
	if err != nil {
		return [4]byte{}, [16]byte{}, err
	}
	ip6, err := allocateLowestIPv6(p6, used6Set)
	if err != nil {
		return [4]byte{}, [16]byte{}, err
	}
	return ip4, ip6, nil
}

func allocateLowestIPv4(p4 netip.Prefix, used map[[4]byte]struct{}) ([4]byte, error) {
	raw := p4.Addr().As4()
	base := binary.BigEndian.Uint32(raw[:])
	hostCount := uint32(1) << (32 - p4.Bits())

	// Offset 0 is network address and offset hostCount-1 is broadcast (ADR-077).
	for offset := uint32(1); offset < hostCount-1; offset++ {
		var cand [4]byte
		binary.BigEndian.PutUint32(cand[:], base+offset)
		if _, exists := used[cand]; !exists {
			return cand, nil
		}
	}
	return [4]byte{}, fmt.Errorf("%w: IPv4 address pool exhausted", ErrPoolExhausted)
}

func allocateLowestIPv6(p6 netip.Prefix, used map[[16]byte]struct{}) ([16]byte, error) {
	base := p6.Addr().As16()
	// ADR-079: lowest free /128 starting at host offset 0x10000 (<prefix>::1:0).
	// :: (0) and ::1 (1) are never allocated.
	for offset := IPv6FirstHostOffset; ; offset++ {
		var cand [16]byte
		copy(cand[:6], base[:6])
		binary.BigEndian.PutUint64(cand[8:16], offset)
		if _, exists := used[cand]; !exists {
			return cand, nil
		}
		if offset == math.MaxUint64 {
			break
		}
	}
	return [16]byte{}, fmt.Errorf("%w: IPv6 address pool exhausted", ErrPoolExhausted)
}

// DetectHostRouteOverlaps checks whether a network's overlay prefixes overlap any
// of the given local prefixes and returns operator warnings without mutating host
// routes (ADR-078). In P1 the caller passes interface prefixes only (ADR-155).
func DetectHostRouteOverlaps(ipv4Prefix, ipv6ULAPrefix string, localPrefixes []netip.Prefix) []string {
	var warnings []string
	if p4, err := netip.ParsePrefix(ipv4Prefix); err == nil && p4.Addr().Is4() {
		p4 = p4.Masked()
		for _, local := range localPrefixes {
			if local.Addr().Is4() && p4.Overlaps(local.Masked()) {
				warnings = append(warnings, fmt.Sprintf(
					"warning: overlay IPv4 prefix %s overlaps local host route %s; an overlapping LAN may shadow overlay addresses",
					p4.String(), local.Masked().String(),
				))
			}
		}
	}
	if p6, err := netip.ParsePrefix(ipv6ULAPrefix); err == nil && p6.Addr().Is6() {
		p6 = p6.Masked()
		for _, local := range localPrefixes {
			if local.Addr().Is6() && p6.Overlaps(local.Masked()) {
				warnings = append(warnings, fmt.Sprintf(
					"warning: overlay IPv6 prefix %s overlaps local host route %s; an overlapping LAN may shadow overlay addresses",
					p6.String(), local.Masked().String(),
				))
			}
		}
	}
	return warnings
}

// LocalInterfacePrefixes returns masked IP prefixes currently configured on host network interfaces,
// excluding loopback addresses.
func LocalInterfacePrefixes() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("inspect local interface addresses: %w", err)
	}
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() {
			continue
		}
		ones, bits := ipNet.Mask.Size()
		if bits != addr.BitLen() || ones <= 0 {
			continue
		}
		out = append(out, netip.PrefixFrom(addr, ones).Masked())
	}
	return out, nil
}
