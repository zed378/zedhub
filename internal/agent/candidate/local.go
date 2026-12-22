package candidate

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
)

const (
	// MaxInterfaces caps host interface scanning (P2-01 section 07, Q-P201-9, initial value).
	MaxInterfaces = 256
	// MaxScannedAddresses caps total interface addresses inspected (P2-01 section 07, Q-P201-9, initial value).
	MaxScannedAddresses = 1024
)

var (
	// ErrNilProvider indicates a nil InterfaceProvider was passed to LocalAddresses.
	ErrNilProvider = errors.New("candidate: nil interface provider")
	// ErrInterfaceEnum is a sanitized failure returned when host interface
	// enumeration fails without leaking interface names or raw OS errors (AB-21).
	ErrInterfaceEnum = errors.New("candidate: interface enumeration failed")
)

// Interface holds the minimal host interface metadata read for local
// candidate enumeration. Interface names are never stored in Candidate records.
type Interface struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Addr
}

// String redacts interface names and addresses (AB-21).
func (Interface) String() string { return "interface" }

// LogValue redacts interface names and addresses (AB-21).
func (Interface) LogValue() slog.Value { return slog.StringValue("interface") }

// InterfaceProvider supplies host interfaces for local candidate enumeration.
type InterfaceProvider interface {
	Interfaces() ([]Interface, error)
}

// Exclude specifies the managed overlay interface and own overlay addresses
// excluded by LocalAddresses (P2-01 section 12).
type Exclude struct {
	OverlayInterface string
	OverlayAddrs     []netip.Addr
}

// String redacts interface names and addresses (AB-21).
func (Exclude) String() string { return "candidate-exclude" }

// LogValue redacts interface names and addresses (AB-21).
func (Exclude) LogValue() slog.Value { return slog.StringValue("candidate-exclude") }

// NetInterfaceProvider implements InterfaceProvider on top of net.Interfaces.
type NetInterfaceProvider struct{}

// Interfaces reads at most MaxInterfaces host interfaces and stops once more
// than MaxScannedAddresses addresses are observed so callers can detect truncation.
func (NetInterfaceProvider) Interfaces() ([]Interface, error) {
	rawIfaces, err := net.Interfaces()
	if err != nil {
		return nil, ErrInterfaceEnum
	}
	out := make([]Interface, 0, min(len(rawIfaces), MaxInterfaces+1))
	totalAddrs := 0
	for i, raw := range rawIfaces {
		if i >= MaxInterfaces {
			// Append one empty sentinel so LocalAddresses reports truncation
			// without querying Addrs on interfaces past the cap.
			out = append(out, Interface{})
			break
		}
		if raw.Flags&net.FlagUp == 0 {
			out = append(out, Interface{Name: raw.Name, Flags: raw.Flags})
			continue
		}
		rawAddrs, err := raw.Addrs()
		if err != nil {
			// Refuse the unreadable interface without failing healthy ones or
			// leaking raw OS errors (AB-21).
			continue
		}
		remaining := MaxScannedAddresses - totalAddrs + 1
		addrs := make([]netip.Addr, 0, min(len(rawAddrs), remaining))
		limitHit := false
		for _, ra := range rawAddrs {
			a, ok := addrFromNetAddr(ra)
			if !ok {
				continue
			}
			addrs = append(addrs, a)
			totalAddrs++
			if totalAddrs > MaxScannedAddresses {
				limitHit = true
				break
			}
		}
		out = append(out, Interface{
			Name:  raw.Name,
			Flags: raw.Flags,
			Addrs: addrs,
		})
		if limitHit {
			break
		}
	}
	return out, nil
}

func addrFromNetAddr(ra net.Addr) (netip.Addr, bool) {
	switch v := ra.(type) {
	case *net.IPNet:
		return netip.AddrFromSlice(v.IP)
	case *net.IPAddr:
		a, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, false
		}
		if v.Zone != "" {
			a = a.WithZone(v.Zone)
		}
		return a, true
	default:
		return netip.Addr{}, false
	}
}

// LocalAddresses returns canonical, deduplicated local addresses ordered by
// P2-01 section 12 retention priority, applying section 12 exclusions and the
// MaxInterfaces / MaxScannedAddresses caps. When a cap is reached, it returns
// the addresses found so far and reports truncated=true.
func LocalAddresses(provider InterfaceProvider, exclude Exclude) (addrs []netip.Addr, truncated bool, err error) {
	if provider == nil {
		return nil, false, ErrNilProvider
	}
	ifaces, err := provider.Interfaces()
	if err != nil {
		return nil, false, ErrInterfaceEnum
	}

	excluded := make(map[netip.Addr]struct{}, len(exclude.OverlayAddrs))
	for _, raw := range exclude.OverlayAddrs {
		if a, ok := normalizeAddr(raw); ok {
			excluded[a] = struct{}{}
		}
	}

	seen := make(map[netip.Addr]struct{})
	scanned := 0
	for i, iface := range ifaces {
		if i >= MaxInterfaces {
			truncated = true
			break
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if exclude.OverlayInterface != "" && iface.Name == exclude.OverlayInterface {
			continue
		}
		for _, raw := range iface.Addrs {
			if scanned >= MaxScannedAddresses {
				truncated = true
				break
			}
			scanned++
			a, ok := normalizeLocalAddr(raw)
			if !ok {
				continue
			}
			if _, skip := excluded[a]; skip {
				continue
			}
			if _, dup := seen[a]; dup {
				continue
			}
			seen[a] = struct{}{}
			addrs = append(addrs, a)
		}
		if truncated {
			break
		}
	}

	slices.SortFunc(addrs, compareLocalAddr)
	return addrs, truncated, nil
}
