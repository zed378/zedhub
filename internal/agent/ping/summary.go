package ping

import "net/netip"

// Summary exposes only ADR-099 packet counts and round-trip times in milliseconds.
// With no matched replies all timing fields are zero.
type Summary struct {
	Transmitted int     `json:"transmitted"`
	Received    int     `json:"received"`
	RTTMinMs    float64 `json:"rttMinMs"`
	RTTAvgMs    float64 `json:"rttAvgMs"`
	RTTMaxMs    float64 `json:"rttMaxMs"`
}

// Summarize counts sent probes, including partial results returned on cancellation.
// Only matched replies contribute to the ADR-099 RTT statistics.
func Summarize(results []Result) Summary {
	summary := Summary{Transmitted: len(results)}
	var total float64
	for _, result := range results {
		if result.Status != StatusOK {
			continue
		}
		rtt := float64(result.RTT) / 1e6
		if summary.Received == 0 || rtt < summary.RTTMinMs {
			summary.RTTMinMs = rtt
		}
		if summary.Received == 0 || rtt > summary.RTTMaxMs {
			summary.RTTMaxMs = rtt
		}
		summary.Received++
		total += rtt
	}
	if summary.Received != 0 {
		summary.RTTAvgMs = total / float64(summary.Received)
	}
	return summary
}

// ParseFamily accepts only the bounded ADR-099 family names; omission means IPv4.
func ParseFamily(value string) (Family, error) {
	if len(value) > 4 {
		return 0, ErrInvalidOptions
	}
	switch value {
	case "", "ipv4":
		return IPv4, nil
	case "ipv6":
		return IPv6, nil
	default:
		return 0, ErrInvalidOptions
	}
}

// SelectTarget selects an address only from the caller's active authorized peer
// addresses (ADR-099, ADR-043). It never falls back to a different family.
// The caller still owns outbound-grant, lease and open-gate checks (P1-10).
func SelectTarget(addresses []netip.Addr, family Family) (netip.Addr, error) {
	if family == 0 {
		family = IPv4
	}
	if family != IPv4 && family != IPv6 {
		return netip.Addr{}, ErrInvalidOptions
	}
	for _, address := range addresses {
		if validTarget(address) && (family == IPv4 && address.Is4() || family == IPv6 && address.Is6()) {
			return address, nil
		}
	}
	return netip.Addr{}, ErrInvalidTarget
}
