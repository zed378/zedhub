// Package wg manages the Linux WireGuard data-plane device (wireguard-go
// userspace default or Linux kernel WireGuard via wgctrl) and owned interface
// links, addresses, and host routes via golang.org/x/sys netlink (ADR-002,
// ADR-092, ADR-094).
package wg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/subnet"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	// TunnelMTU is the P1 overlay MTU (initial value, ADR-092).
	TunnelMTU = 1280

	// KeySize is the Curve25519 WireGuard key width.
	KeySize = 32
)

var (
	// ErrUnsupportedPlatform reports that WireGuard dataplane setup is Linux-only in P1.
	ErrUnsupportedPlatform = errors.New("wireguard dataplane is unsupported on this operating system")
	// ErrInvalidConfig reports an invalid device, backend, or interface configuration.
	ErrInvalidConfig = errors.New("wg: invalid dataplane configuration")
	// ErrOwnershipCollision reports an existing interface whose type or ownership is unverified (ADR-057).
	ErrOwnershipCollision = errors.New("wg: interface ownership collision")
	// ErrVerificationMismatch reports kernel/wgctrl state diverging from the candidate view.
	ErrVerificationMismatch = errors.New("wg: dataplane verification mismatch")
	// ErrIsolationFailed reports failure to bring down or strip the owned interface (ADR-055).
	ErrIsolationFailed = errors.New("wg: owned interface isolation failed")
)

// Backend selects the WireGuard implementation (ADR-002).
type Backend uint8

const (
	// BackendUserspace uses wireguard-go TUN + UAPI + wgctrl (P1 default).
	BackendUserspace Backend = iota
	// BackendKernel uses Linux kernel WireGuard netlink + wgctrl.
	BackendKernel
)

func (b Backend) String() string {
	switch b {
	case BackendUserspace:
		return "wireguard-go"
	case BackendKernel:
		return "linux-kernel"
	default:
		return "unknown"
	}
}

// PrivateKey holds a 32-byte Curve25519 WireGuard private key behind two
// pointer levels so fmt and slog cannot expose private key bytes (AB-21).
type PrivateKey struct {
	secret **[KeySize]byte
}

// NewPrivateKey wraps a 32-byte WireGuard private key in a redacted holder.
func NewPrivateKey(raw [KeySize]byte) (PrivateKey, error) {
	if raw == ([KeySize]byte{}) {
		return PrivateKey{}, fmt.Errorf("%w: zero private key", ErrInvalidConfig)
	}
	buf := new([KeySize]byte)
	*buf = raw
	return PrivateKey{secret: &buf}, nil
}

func (k PrivateKey) copyBytes() ([KeySize]byte, bool) {
	if k.secret == nil || *k.secret == nil {
		return [KeySize]byte{}, false
	}
	return **k.secret, true
}

// String redacts the WireGuard private key (AB-21).
func (PrivateKey) String() string { return diag.Redacted }

// GoString redacts the WireGuard private key (AB-21).
func (PrivateKey) GoString() string { return diag.Redacted }

// Format redacts the WireGuard private key across all fmt verbs (AB-21).
func (PrivateKey) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText redacts the WireGuard private key from text serialization (AB-21).
func (PrivateKey) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts the WireGuard private key from slog output (AB-21).
func (PrivateKey) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// DeviceSpec is the complete validated dataplane configuration derived from
// an admission.ValidatedView.
type DeviceSpec struct {
	PrivateKey    PrivateKey
	PublicKey     [KeySize]byte
	ListenPort    int
	MTU           int
	SelfAddresses []netip.Prefix
	Peers         []admission.WireGuardPeer
}

// ManagerConfig configures a WireGuard dataplane manager.
type ManagerConfig struct {
	InterfaceName string
	Backend       Backend
	ListenPort    int
	// Wrap puts the packet filter in front of the adapter. Windows requires it,
	// because no filter of the system stands there (ADR-218).
	Wrap func(tun.Device) tun.Device
}

// ExitRouting is what the user chose about an exit node (ADR-216).
type ExitRouting struct {
	Selected bool
	// AllowLAN keeps directly attached networks reachable outside the tunnel.
	AllowLAN bool
}

// Dataplane is the WireGuard/link/address/route contract driven by the P1-09
// deny barrier.
type Dataplane interface {
	EnsureDevice(ctx context.Context, allowExistingOwned bool) error
	Apply(ctx context.Context, spec DeviceSpec) error
	Verify(ctx context.Context, spec DeviceSpec) error
	Isolate(ctx context.Context) error
	Teardown(ctx context.Context) error
}

// ValidateDeviceSpec checks exact host addresses, approved routes and the P1 MTU.
func ValidateDeviceSpec(spec DeviceSpec) error {
	if _, ok := spec.PrivateKey.copyBytes(); !ok {
		return fmt.Errorf("%w: missing private key", ErrInvalidConfig)
	}
	if spec.PublicKey == ([KeySize]byte{}) {
		return fmt.Errorf("%w: missing public key", ErrInvalidConfig)
	}
	if spec.ListenPort < 0 || spec.ListenPort > 65535 {
		return fmt.Errorf("%w: invalid listen port", ErrInvalidConfig)
	}
	if spec.MTU != TunnelMTU {
		return fmt.Errorf("%w: P1 MTU must be %d", ErrInvalidConfig, TunnelMTU)
	}
	if err := admission.ValidateAllowedIPs(spec.SelfAddresses); err != nil {
		return err
	}
	// ADR-046 and hard rule 6 require bounded, unique peer ownership of each
	// host address; wgctrl otherwise silently reassigns duplicate AllowedIPs.
	if len(spec.Peers) > 49 {
		return fmt.Errorf("%w: too many peers", ErrInvalidConfig)
	}
	keys := make(map[[KeySize]byte]bool, len(spec.Peers))
	addresses := make(map[netip.Addr]bool, 2+len(spec.Peers)*2)
	for _, p := range spec.SelfAddresses {
		addresses[p.Addr()] = true
	}
	for _, peer := range spec.Peers {
		if peer.PublicKey == ([KeySize]byte{}) || peer.PublicKey == spec.PublicKey {
			return fmt.Errorf("%w: invalid peer public key", ErrInvalidConfig)
		}
		if err := admission.ValidateAllowedIPs(peer.AllowedIPs); err != nil {
			return err
		}
		if keys[peer.PublicKey] {
			return fmt.Errorf("%w: duplicate peer public key", ErrInvalidConfig)
		}
		keys[peer.PublicKey] = true
		for _, p := range peer.AllowedIPs {
			if addresses[p.Addr()] {
				return fmt.Errorf("%w: overlapping host address", ErrInvalidConfig)
			}
			addresses[p.Addr()] = true
		}
	}
	if err := validateExitRoutes(spec.Peers); err != nil {
		return err
	}
	return validateSubnetRoutes(spec.Peers, addresses)
}

// validateExitRoutes allows default routes for one peer alone, the exit that the
// user selected (hard rule 6, AB-19).
func validateExitRoutes(peers []admission.WireGuardPeer) error {
	found := false
	for _, peer := range peers {
		if len(peer.ExitRoutes) == 0 {
			continue
		}
		if found || len(peer.ExitRoutes) > len(subnet.Defaults) {
			return fmt.Errorf("%w: more than one exit", ErrInvalidConfig)
		}
		found = true
		for i, r := range peer.ExitRoutes {
			if !slices.Contains(subnet.Defaults[:], r) || slices.Contains(peer.ExitRoutes[:i], r) {
				return fmt.Errorf("%w: invalid exit route", ErrInvalidConfig)
			}
		}
	}
	return nil
}

// validateSubnetRoutes allows one peer for each address behind a subnet router.
// WireGuard would move an overlapping prefix to the last peer (AB-18).
func validateSubnetRoutes(peers []admission.WireGuardPeer, hosts map[netip.Addr]bool) error {
	var all []netip.Prefix
	for _, peer := range peers {
		if len(peer.Routes) > subnet.MaxPerNode {
			return fmt.Errorf("%w: too many subnet routes", ErrInvalidConfig)
		}
		for _, r := range peer.Routes {
			if _, err := subnet.Parse(r.String()); err != nil || subnet.Overlaps(r, all) {
				return fmt.Errorf("%w: invalid subnet route", ErrInvalidConfig)
			}
			all = append(all, r)
		}
	}
	for addr := range hosts {
		if slices.ContainsFunc(all, func(r netip.Prefix) bool { return r.Contains(addr) }) {
			return fmt.Errorf("%w: subnet route covers an overlay address", ErrInvalidConfig)
		}
	}
	return nil
}

// BuildDeviceSpec converts a ValidatedView into a DeviceSpec for dataplane apply.
func BuildDeviceSpec(priv PrivateKey, listenPort int, view *admission.ValidatedView) (DeviceSpec, error) {
	if view == nil {
		return DeviceSpec{}, fmt.Errorf("%w: nil validated view", ErrInvalidConfig)
	}
	spec := DeviceSpec{
		PrivateKey:    priv,
		PublicKey:     view.View.Self.NodePublicKey,
		ListenPort:    listenPort,
		MTU:           TunnelMTU,
		SelfAddresses: append([]netip.Prefix(nil), view.SelfPrefixes...),
		Peers:         append([]admission.WireGuardPeer(nil), view.Peers...),
	}
	// P1-09 plans must remain immutable while the barrier owns its candidate.
	for i := range spec.Peers {
		spec.Peers[i].AllowedIPs = slices.Clone(view.Peers[i].AllowedIPs)
		spec.Peers[i].Routes = slices.Clone(view.Peers[i].Routes)
		spec.Peers[i].ExitRoutes = slices.Clone(view.Peers[i].ExitRoutes)
		if view.Peers[i].Endpoint != nil {
			ep := *view.Peers[i].Endpoint
			spec.Peers[i].Endpoint = &ep
		}
	}
	if err := ValidateDeviceSpec(spec); err != nil {
		return DeviceSpec{}, err
	}
	return spec, nil
}
