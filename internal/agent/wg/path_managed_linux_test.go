//go:build linux

package wg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type pmFakeWGControl struct {
	deviceCalls int
	configCalls int
	dev         *wgtypes.Device
}

func (f *pmFakeWGControl) Device(string) (*wgtypes.Device, error) {
	f.deviceCalls++
	if f.dev == nil {
		return &wgtypes.Device{}, nil
	}
	return f.dev, nil
}

func (f *pmFakeWGControl) ConfigureDevice(string, wgtypes.Config) error {
	f.configCalls++
	return nil
}

func (f *pmFakeWGControl) Close() error { return nil }

func pmManagedSpec(t *testing.T) DeviceSpec {
	t.Helper()
	s := testSpec(t)
	s.Peers[0].PathManaged = true
	return s
}

func TestManagerSupportsPeerPathsLinux(t *testing.T) {
	userspace, err := NewManager(ManagerConfig{InterfaceName: "zh0", Backend: BackendUserspace})
	if err != nil {
		t.Fatalf("NewManager(userspace): %v", err)
	}
	if !userspace.SupportsPeerPaths() {
		t.Fatal("userspace Manager must report SupportsPeerPaths() == true")
	}

	kernel, err := NewManager(ManagerConfig{InterfaceName: "zh1", Backend: BackendKernel})
	if err != nil {
		t.Fatalf("NewManager(kernel): %v", err)
	}
	if kernel.SupportsPeerPaths() {
		t.Fatal("kernel Manager must report SupportsPeerPaths() == false")
	}
}

func TestManagerRefusesPathManagedOnKernelOrNilMuxBind(t *testing.T) {
	spec := pmManagedSpec(t)
	ctx := context.Background()

	cases := []struct {
		name    string
		backend Backend
		mux     *MuxBind
	}{
		{name: "kernel-no-mux", backend: BackendKernel, mux: nil},
		{name: "kernel-with-mux", backend: BackendKernel, mux: NewMuxBind(newFakeBind(51820, 8))},
		{name: "userspace-no-mux", backend: BackendUserspace, mux: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &pmFakeWGControl{}
			m := &Manager{
				ifname:   "zh0",
				backend:  tc.backend,
				owned:    true,
				wgClient: fake,
			}
			if tc.mux != nil {
				m.muxBind.Store(tc.mux)
			}
			if err := m.Apply(ctx, spec); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Apply err=%v, want ErrInvalidConfig", err)
			}
			if err := m.Verify(ctx, spec); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Verify err=%v, want ErrInvalidConfig", err)
			}
			if fake.deviceCalls != 0 || fake.configCalls != 0 {
				t.Fatalf("wgControl called before refusal: device=%d config=%d", fake.deviceCalls, fake.configCalls)
			}
			if tc.mux != nil {
				if _, ok := tc.mux.peerSyntheticAddr(spec.Peers[0].PublicKey); ok {
					t.Fatal("peer registered despite refusal")
				}
			}
		})
	}
}

func TestManagerStopUserspaceResetsPathState(t *testing.T) {
	mux := NewMuxBind(newFakeBind(51820, 8))
	key := wgtypes.Key{0x77}
	m := &Manager{
		ifname:  "zh0",
		backend: BackendUserspace,
		pathState: peerPathState{
			bind:    mux,
			managed: map[wgtypes.Key]bool{key: true},
		},
	}
	m.muxBind.Store(mux)

	m.stopUserspaceDeviceLocked()
	if m.MuxBind() != nil || m.pathState.bind != nil || len(m.pathState.managed) != 0 {
		t.Fatal("stopUserspaceDeviceLocked did not reset peer path state")
	}
}

func TestManagerVerifyWGPeersPathManaged(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	ignoredEP := netip.MustParseAddrPort("192.0.2.5:51820")
	mux := NewMuxBind(newFakeBind(51820, 8))
	peer := makePeerSpec(0x21, allowed, &ignoredEP, true)

	if _, err := resolveManagedForVerify(mux, []admission.WireGuardPeer{peer}); !errors.Is(err, ErrVerificationMismatch) {
		t.Fatalf("unregistered err=%v, want ErrVerificationMismatch", err)
	}
	synth, err := mux.RegisterPeerPath(peer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveManagedForVerify(mux, []admission.WireGuardPeer{peer})
	if err != nil {
		t.Fatal(err)
	}
	ipNets := []net.IPNet{{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)}}

	good := []wgtypes.Peer{{
		PublicKey:  wgtypes.Key(peer.PublicKey),
		AllowedIPs: ipNets,
		Endpoint:   net.UDPAddrFromAddrPort(synth),
	}}
	if err := verifyWGPeers(good, resolved); err != nil {
		t.Fatalf("matching synthetic endpoint rejected: %v", err)
	}

	wrong := []wgtypes.Peer{{
		PublicKey:  wgtypes.Key(peer.PublicKey),
		AllowedIPs: ipNets,
		Endpoint:   net.UDPAddrFromAddrPort(ignoredEP),
	}}
	if err := verifyWGPeers(wrong, resolved); !errors.Is(err, ErrVerificationMismatch) {
		t.Fatalf("wrong endpoint err=%v, want ErrVerificationMismatch", err)
	}

	missing := []wgtypes.Peer{{
		PublicKey:  wgtypes.Key(peer.PublicKey),
		AllowedIPs: ipNets,
	}}
	if err := verifyWGPeers(missing, resolved); !errors.Is(err, ErrVerificationMismatch) {
		t.Fatalf("missing endpoint err=%v, want ErrVerificationMismatch", err)
	}
}
