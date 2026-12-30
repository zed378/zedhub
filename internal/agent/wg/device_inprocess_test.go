//go:build windows || darwin

package wg

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// fakeHost keeps addresses and routes in memory. No test here changes the system.
type fakeHost struct {
	present       bool
	address       []netip.Prefix
	route         []netip.Prefix
	other         []netip.Prefix
	failPrepare   error
	failReady     error
	failDelRoute  error
	added, gone   int
	askedSubnets  []netip.Prefix
	keepsAdapters bool
	askedName     string
}

func (h *fakeHost) exists(name string) (bool, error) {
	h.askedName = name
	return h.present, nil
}

func (h *fakeHost) prepare(context.Context, uint64, uint32) error { return h.failPrepare }
func (h *fakeHost) ready(uint64, uint32) error                    { return h.failReady }
func (h *fakeHost) addrs(uint64) ([]netip.Prefix, error)          { return slices.Clone(h.address), nil }
func (h *fakeHost) routes(uint64) ([]netip.Prefix, error)         { return slices.Clone(h.route), nil }

func (h *fakeHost) change(set *[]netip.Prefix, p netip.Prefix, add bool) error {
	at := slices.Index(*set, p)
	switch {
	case add && at < 0:
		*set = append(*set, p)
		h.added++
	case !add && at >= 0:
		*set = slices.Delete(*set, at, at+1)
		h.gone++
	default:
		return errors.New("fake host: no such change")
	}
	return nil
}

func (h *fakeHost) addAddr(_ uint64, p netip.Prefix) error  { return h.change(&h.address, p, true) }
func (h *fakeHost) delAddr(_ uint64, p netip.Prefix) error  { return h.change(&h.address, p, false) }
func (h *fakeHost) addRoute(_ uint64, p netip.Prefix) error { return h.change(&h.route, p, true) }
func (h *fakeHost) delRoute(_ uint64, p netip.Prefix) error {
	if h.failDelRoute != nil {
		return h.failDelRoute
	}
	return h.change(&h.route, p, false)
}

func (h *fakeHost) others(_ uint64, subnets []netip.Prefix) ([]netip.Prefix, error) {
	h.askedSubnets = subnets
	return slices.Clone(h.other), nil
}

type closingTUN struct {
	tun.Device
	closed func()
}

func (c closingTUN) Close() error {
	c.closed()
	return c.Device.Close()
}

func newFakeManager(t *testing.T) (*Manager, *fakeHost, *int) {
	t.Helper()
	host, wrapped := &fakeHost{}, new(int)
	m, err := NewManager(ManagerConfig{InterfaceName: "zedhub0", Backend: BackendUserspace, Wrap: func(d tun.Device) tun.Device {
		*wrapped++
		return d
	}})
	if err != nil {
		t.Fatal(err)
	}
	router := newMemRouter()
	m.host = host
	m.bind = func() conn.Bind { return router.newBind(netip.MustParseAddrPort("192.0.2.1:51820")) }
	m.open = func(string, int) (tun.Device, string, uint64, error) {
		host.present = true
		return closingTUN{tuntest.NewChannelTUN().TUN(), func() { host.present = host.keepsAdapters }}, "utun7", 7, nil
	}
	t.Cleanup(func() {
		host.keepsAdapters, host.failDelRoute = false, nil
		if m.wgDev != nil {
			_ = m.Teardown(context.Background())
		}
	})
	return m, host, wrapped
}

func inProcessSpec(t *testing.T) DeviceSpec {
	t.Helper()
	s := testSpec(t)
	raw, _ := s.PrivateKey.copyBytes()
	s.PublicKey = wgtypes.Key(raw).PublicKey()
	s.Peers[0].PublicKey = mustGenKey(t).PublicKey()
	return s
}

func prefixes(in ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(in))
	for i, s := range in {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestInProcessNeedsFilterAndUserspace(t *testing.T) {
	wrap := func(d tun.Device) tun.Device { return d }
	for name, cfg := range map[string]ManagerConfig{
		"no filter": {InterfaceName: "zedhub0", Backend: BackendUserspace},
		"kernel":    {InterfaceName: "zedhub0", Backend: BackendKernel, Wrap: wrap},
		"port":      {InterfaceName: "zedhub0", Backend: BackendUserspace, Wrap: wrap, ListenPort: 65536},
		"name":      {InterfaceName: "bad name;", Backend: BackendUserspace, Wrap: wrap},
	} {
		if _, err := NewManager(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInProcessLifecycle(t *testing.T) {
	ctx := context.Background()
	m, host, wrapped := newFakeManager(t)
	host.address = prefixes("fe80::1/64")    // added by the system
	host.route = prefixes("198.51.100.0/24") // added by somebody else
	if err := m.EnsureDevice(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureDevice(ctx, false); err != nil || *wrapped != 1 {
		t.Fatalf("second EnsureDevice = %v, filters = %d", err, *wrapped)
	}
	spec := inProcessSpec(t)
	if err := m.Apply(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if !equalPrefixSets(host.address, spec.SelfAddresses) || !equalPrefixSets(host.route, spec.Peers[0].AllowedIPs) {
		t.Fatalf("addresses %v, routes %v", host.address, host.route)
	}
	added, gone := host.added, host.gone
	if err := m.Apply(ctx, spec); err != nil || host.added != added || host.gone != gone {
		t.Fatalf("second Apply changed the host: %v", err)
	}
	if h, err := m.PeerHandshakes(ctx); err != nil || len(h) != 1 || !h[spec.Peers[0].PublicKey].IsZero() {
		t.Fatalf("handshakes = %v, %v", h, err)
	}
	if traffic, err := m.Traffic(ctx); err != nil || len(traffic) != 1 {
		t.Fatalf("traffic = %v, %v", traffic, err)
	}

	if err := m.Isolate(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.address)+len(host.route) != 0 {
		t.Fatal("isolation left an address or a route")
	}
	if h, err := m.PeerHandshakes(ctx); err != nil || len(h) != 0 {
		t.Fatalf("isolation left peers: %v, %v", h, err)
	}
	if err := m.Verify(ctx, spec); !errors.Is(err, ErrVerificationMismatch) {
		t.Fatalf("Verify after isolation = %v", err)
	}
	if m.AdapterName() != "utun7" {
		t.Fatalf("adapter name = %q", m.AdapterName())
	}
	if err := m.Teardown(ctx); err != nil || host.present || m.MuxBind() != nil {
		t.Fatalf("Teardown = %v", err)
	}
	if host.askedName != "utun7" || m.AdapterName() != "" {
		t.Fatalf("the absence of %q was proved, name now %q", host.askedName, m.AdapterName())
	}
	if err := m.Apply(ctx, spec); !errors.Is(err, ErrOwnershipCollision) {
		t.Fatalf("Apply without adapter = %v", err)
	}
	if err := m.EnsureDevice(ctx, false); err != nil || *wrapped != 2 {
		t.Fatalf("new adapter = %v, filters = %d", err, *wrapped)
	}
}

func TestInProcessVerifySeesEachDifference(t *testing.T) {
	for name, change := range map[string]func(*Manager, *fakeHost, *DeviceSpec){
		"address added": func(_ *Manager, h *fakeHost, _ *DeviceSpec) {
			h.address = append(h.address, prefixes("192.0.2.9/32")...)
		},
		"address missing": func(_ *Manager, h *fakeHost, _ *DeviceSpec) { h.address = nil },
		"route added":     func(_ *Manager, h *fakeHost, _ *DeviceSpec) { h.route = append(h.route, prefixes("0.0.0.0/0")...) },
		"route missing":   func(_ *Manager, h *fakeHost, _ *DeviceSpec) { h.route = h.route[1:] },
		"settings":        func(_ *Manager, h *fakeHost, _ *DeviceSpec) { h.failReady = errAdapter },
		"key":             func(_ *Manager, _ *fakeHost, s *DeviceSpec) { s.PublicKey[0] ^= 1 },
		"port":            func(_ *Manager, _ *fakeHost, s *DeviceSpec) { s.ListenPort = 1 },
		"allowed ips": func(_ *Manager, h *fakeHost, s *DeviceSpec) {
			s.Peers[0].AllowedIPs = prefixes("100.64.0.3/32")
			h.route = slices.Clone(s.Peers[0].AllowedIPs)
		},
		"extra peer": func(m *Manager, _ *fakeHost, _ *DeviceSpec) {
			key, _ := wgtypes.GeneratePrivateKey()
			_ = configureDevice(m.wgDev, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: key.PublicKey()}}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, host, _ := newFakeManager(t)
			ctx, spec := context.Background(), inProcessSpec(t)
			if err := errors.Join(m.EnsureDevice(ctx, false), m.Apply(ctx, spec), m.Verify(ctx, spec)); err != nil {
				t.Fatal(err)
			}
			change(m, host, &spec)
			if err := m.Verify(ctx, spec); !errors.Is(err, ErrVerificationMismatch) {
				t.Fatalf("Verify = %v", err)
			}
		})
	}
}

func TestInProcessRefusesForeignAdapter(t *testing.T) {
	if !choosesAdapterName {
		t.Skip("the system chooses a free name")
	}
	m, host, wrapped := newFakeManager(t)
	host.present = true
	if err := m.EnsureDevice(context.Background(), true); !errors.Is(err, ErrOwnershipCollision) || *wrapped != 0 {
		t.Fatalf("EnsureDevice = %v", err)
	}
}

func TestInProcessClosesAdapterThatCannotBePrepared(t *testing.T) {
	m, host, wrapped := newFakeManager(t)
	host.failPrepare = errAdapter
	if err := m.EnsureDevice(context.Background(), false); !errors.Is(err, errAdapter) || host.present || *wrapped != 0 {
		t.Fatalf("EnsureDevice = %v, adapter present %t", err, host.present)
	}
}

// A route that cannot be removed fails the isolation, but not the removal of the
// adapter, which takes the route with it.
func TestInProcessTeardownAfterFailedIsolation(t *testing.T) {
	m, host, _ := newFakeManager(t)
	ctx := context.Background()
	if err := errors.Join(m.EnsureDevice(ctx, false), m.Apply(ctx, inProcessSpec(t))); err != nil {
		t.Fatal(err)
	}
	host.failDelRoute = errors.New("denied")
	if err := m.Isolate(ctx); !errors.Is(err, ErrIsolationFailed) {
		t.Fatalf("Isolate = %v", err)
	}
	if err := m.Teardown(ctx); err != nil || host.present {
		t.Fatalf("Teardown = %v", err)
	}
}

func TestInProcessTeardownProvesAbsence(t *testing.T) {
	m, host, _ := newFakeManager(t)
	ctx := context.Background()
	if err := m.EnsureDevice(ctx, false); err != nil {
		t.Fatal(err)
	}
	host.keepsAdapters = true
	if err := m.Teardown(ctx); !errors.Is(err, ErrIsolationFailed) {
		t.Fatalf("Teardown = %v", err)
	}
}

func TestAB18_InProcessSubnetRouteConflict(t *testing.T) {
	m, host, _ := newFakeManager(t)
	ctx, spec := context.Background(), inProcessSpec(t)
	spec.Peers[0].Routes = prefixes("10.1.0.0/16", "10.2.0.0/16")
	host.other = prefixes("10.1.5.0/24")
	if err := errors.Join(m.EnsureDevice(ctx, false), m.Apply(ctx, spec), m.Verify(ctx, spec)); err != nil {
		t.Fatal(err)
	}
	if got := m.RouteConflicts(); !slices.Equal(got, prefixes("10.1.0.0/16")) || slices.Contains(host.route, got[0]) {
		t.Fatalf("conflicts %v, routes %v", got, host.route)
	}
	if len(host.askedSubnets) != 2 {
		t.Fatal("routes of other adapters not compared with the subnets")
	}
	host.other = prefixes("10.2.0.0/24")
	if err := errors.Join(m.RefreshRoutes(ctx), m.Verify(ctx, spec)); err != nil {
		t.Fatal(err)
	}
	if got := m.RouteConflicts(); !slices.Equal(got, prefixes("10.2.0.0/16")) || !slices.Contains(host.route, prefixes("10.1.0.0/16")[0]) {
		t.Fatalf("after the change: conflicts %v, routes %v", got, host.route)
	}
}

func TestInProcessRefusesExit(t *testing.T) {
	m, _, _ := newFakeManager(t)
	ctx, spec := context.Background(), inProcessSpec(t)
	if _, ok := any(m).(interface {
		SetExit(context.Context, ExitRouting) error
	}); ok {
		t.Fatal("the agent would offer exits on this system")
	}
	if err := m.EnsureDevice(ctx, false); err != nil {
		t.Fatal(err)
	}
	spec.Peers[0].ExitRoutes = prefixes("0.0.0.0/0", "::/0")
	if err := m.Apply(ctx, spec); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Apply with exit routes = %v", err)
	}
}

func TestAB21_DeviceStateHasNoPrivateKey(t *testing.T) {
	m, _, _ := newFakeManager(t)
	ctx, spec := context.Background(), inProcessSpec(t)
	if err := errors.Join(m.EnsureDevice(ctx, false), m.Apply(ctx, spec)); err != nil {
		t.Fatal(err)
	}
	dev, err := readDevice(m.wgDev)
	if err != nil {
		t.Fatal(err)
	}
	if dev.PrivateKey != (wgtypes.Key{}) || dev.PublicKey != wgtypes.Key(spec.PublicKey) {
		t.Fatal("the device state holds the private key or a wrong public key")
	}
	if err := configureDevice(m.wgDev, wgtypes.Config{ListenPort: new(-1)}); err != errDevice { //nolint:errorlint // exactly this value, without the text of wireguard-go
		t.Fatalf("error = %v", err)
	}
}

func FuzzAB04_DeviceUAPI(f *testing.F) {
	f.Add([]byte("listen_port=1\npublic_key=" + hex.EncodeToString(make([]byte, 32)) + "\nendpoint=[2001:db8::1%3]:1\nallowed_ip=::/0\n\n"))
	f.Add([]byte("private_key=00\nallowed_ip=10.0.0.0/33\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		dev, err := parseDeviceUAPI(raw)
		if err != nil && (err != errDevice || dev.Peers != nil) { //nolint:errorlint // exactly this value
			t.Fatal("an error came with text or data")
		}
	})
}
