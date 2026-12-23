package wg

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type recordedWG struct {
	peers  map[wgtypes.Key]wgtypes.Peer
	calls  []wgtypes.Config
	onCall func(wgtypes.Config) error
}

func newRecordedWG() *recordedWG {
	return &recordedWG{peers: make(map[wgtypes.Key]wgtypes.Peer)}
}

func (r *recordedWG) actual() []wgtypes.Peer {
	out := make([]wgtypes.Peer, 0, len(r.peers))
	for _, p := range r.peers {
		out = append(out, p)
	}
	return out
}

func (r *recordedWG) configure(cfg wgtypes.Config) error {
	r.calls = append(r.calls, cfg)
	if r.onCall != nil {
		if err := r.onCall(cfg); err != nil {
			return err
		}
	}
	if cfg.ReplacePeers {
		clear(r.peers)
	}
	for _, pc := range cfg.Peers {
		if pc.Remove {
			delete(r.peers, pc.PublicKey)
			continue
		}
		p := r.peers[pc.PublicKey]
		p.PublicKey = pc.PublicKey
		if pc.ReplaceAllowedIPs {
			p.AllowedIPs = slices.Clone(pc.AllowedIPs)
		}
		if pc.Endpoint != nil {
			ep := *pc.Endpoint
			p.Endpoint = &ep
		}
		r.peers[pc.PublicKey] = p
	}
	return nil
}

func (r *recordedWG) counts() (removes, adds int) {
	for _, call := range r.calls {
		for _, pc := range call.Peers {
			if pc.Remove {
				removes++
			} else {
				adds++
			}
		}
	}
	return removes, adds
}

func (r *recordedWG) resetCalls() {
	r.calls = nil
}

func makePeerSpec(id byte, allowed []netip.Prefix, ep *netip.AddrPort, managed bool) admission.WireGuardPeer {
	var key [KeySize]byte
	key[0] = id
	key[31] = 0x55
	var epCopy *netip.AddrPort
	if ep != nil {
		c := *ep
		epCopy = &c
	}
	return admission.WireGuardPeer{
		PublicKey:   key,
		AllowedIPs:  slices.Clone(allowed),
		Endpoint:    epCopy,
		PathManaged: managed,
	}
}

func make49Peers(prefix byte, ipBase byte, managed bool) []admission.WireGuardPeer {
	peers := make([]admission.WireGuardPeer, 49)
	for i := range peers {
		var key [KeySize]byte
		key[0] = prefix
		key[1] = byte(i + 1)
		allowed := []netip.Prefix{
			netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, ipBase, byte(i + 1)}), 32),
		}
		peers[i] = admission.WireGuardPeer{
			PublicKey:   key,
			AllowedIPs:  allowed,
			PathManaged: managed,
		}
	}
	return peers
}

func udpAddrEqual(got *net.UDPAddr, want netip.AddrPort) bool {
	if got == nil || got.Zone != "" || got.Port < 0 || got.Port > 65535 {
		return false
	}
	addr, ok := netip.AddrFromSlice(got.IP)
	if !ok {
		return false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(got.Port)) == want
}

func assertCompleteReplacement(t *testing.T, rec *recordedWG, key wgtypes.Key, wantAllowed []netip.Prefix, wantEP *netip.AddrPort) {
	t.Helper()
	removes, adds := rec.counts()
	if removes != 1 || adds != 1 {
		t.Fatalf("removes=%d adds=%d, want 1 removal and 1 complete replacement", removes, adds)
	}
	var added wgtypes.PeerConfig
	foundRemove := false
	foundAdd := false
	for _, call := range rec.calls {
		for _, pc := range call.Peers {
			if pc.PublicKey != key {
				t.Fatalf("unexpected peer mutation")
			}
			if pc.Remove {
				if foundAdd {
					t.Fatal("removal appeared after replacement")
				}
				foundRemove = true
			} else {
				added = pc
				foundAdd = true
			}
		}
	}
	if !foundRemove || !foundAdd {
		t.Fatalf("foundRemove=%v foundAdd=%v", foundRemove, foundAdd)
	}
	if !added.ReplaceAllowedIPs || !sameAllowedIPs(added.AllowedIPs, wantAllowed) {
		t.Fatalf("replacement did not install full AllowedIPs")
	}
	if wantEP == nil {
		if added.Endpoint != nil {
			t.Fatalf("expected nil endpoint, got non-nil")
		}
		return
	}
	if !udpAddrEqual(added.Endpoint, *wantEP) {
		t.Fatalf("replacement endpoint mismatch")
	}
}

func TestPathManagedTransitions(t *testing.T) {
	allowed := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.2/32"),
		netip.MustParsePrefix("fd00::2/128"),
	}
	pinnedEP := netip.MustParseAddrPort("192.0.2.5:51820")
	roamedEP := netip.MustParseAddrPort("198.51.100.7:51820")

	t.Run("managed-to-pinned", func(t *testing.T) {
		mux := NewMuxBind(newFakeBind(51820, 8))
		rec := newRecordedWG()
		var state peerPathState
		initial := []admission.WireGuardPeer{makePeerSpec(1, allowed, nil, true)}
		pinned, err := state.planAndApply(rec.actual(), initial, nil, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		key := wgtypes.Key(initial[0].PublicKey)
		if _, ok := mux.peerSyntheticAddr(initial[0].PublicKey); !ok {
			t.Fatal("peer not registered after initial managed apply")
		}

		rec.resetCalls()
		var stillRegisteredAtRemove bool
		rec.onCall = func(cfg wgtypes.Config) error {
			if len(cfg.Peers) == 1 && cfg.Peers[0].Remove {
				_, stillRegisteredAtRemove = mux.peerSyntheticAddr(initial[0].PublicKey)
			}
			return nil
		}
		wanted := []admission.WireGuardPeer{makePeerSpec(1, allowed, &pinnedEP, false)}
		pinned, err = state.planAndApply(rec.actual(), wanted, pinned, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatalf("transition apply: %v", err)
		}
		if !stillRegisteredAtRemove {
			t.Fatal("peer was unregistered before WireGuard removal")
		}
		if _, ok := mux.peerSyntheticAddr(initial[0].PublicKey); ok {
			t.Fatal("peer remained registered after managed-to-pinned")
		}
		if !pinned[key] {
			t.Fatal("pinnedEndpoints not updated for pinned peer")
		}
		assertCompleteReplacement(t, rec, key, allowed, &pinnedEP)
	})

	t.Run("managed-to-learned", func(t *testing.T) {
		mux := NewMuxBind(newFakeBind(51820, 8))
		rec := newRecordedWG()
		var state peerPathState
		initial := []admission.WireGuardPeer{makePeerSpec(2, allowed, nil, true)}
		pinned, err := state.planAndApply(rec.actual(), initial, nil, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		key := wgtypes.Key(initial[0].PublicKey)

		rec.resetCalls()
		var stillRegisteredAtRemove bool
		rec.onCall = func(cfg wgtypes.Config) error {
			if len(cfg.Peers) == 1 && cfg.Peers[0].Remove {
				_, stillRegisteredAtRemove = mux.peerSyntheticAddr(initial[0].PublicKey)
			}
			return nil
		}
		wanted := []admission.WireGuardPeer{makePeerSpec(2, allowed, nil, false)}
		pinned, err = state.planAndApply(rec.actual(), wanted, pinned, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatalf("transition apply: %v", err)
		}
		if !stillRegisteredAtRemove {
			t.Fatal("peer was unregistered before WireGuard removal")
		}
		if _, ok := mux.peerSyntheticAddr(initial[0].PublicKey); ok {
			t.Fatal("peer remained registered after managed-to-learned")
		}
		if pinned[key] {
			t.Fatal("learned peer marked pinned")
		}
		assertCompleteReplacement(t, rec, key, allowed, nil)
	})

	for _, roamed := range []bool{false, true} {
		name := "learned-to-managed"
		if roamed {
			name = "learned-roamed-to-managed"
		}
		t.Run(name, func(t *testing.T) {
			mux := NewMuxBind(newFakeBind(51820, 8))
			rec := newRecordedWG()
			var state peerPathState
			initial := []admission.WireGuardPeer{makePeerSpec(3, allowed, nil, false)}
			pinned, err := state.planAndApply(rec.actual(), initial, nil, mux, wgtypes.Config{}, rec.configure)
			if err != nil {
				t.Fatalf("initial apply: %v", err)
			}
			key := wgtypes.Key(initial[0].PublicKey)
			if roamed {
				p := rec.peers[key]
				p.Endpoint = net.UDPAddrFromAddrPort(roamedEP)
				rec.peers[key] = p
			}

			rec.resetCalls()
			ignoredEP := pinnedEP
			wanted := []admission.WireGuardPeer{makePeerSpec(3, allowed, &ignoredEP, true)}
			pinned, err = state.planAndApply(rec.actual(), wanted, pinned, mux, wgtypes.Config{}, rec.configure)
			if err != nil {
				t.Fatalf("transition apply: %v", err)
			}
			synth, ok := mux.peerSyntheticAddr(initial[0].PublicKey)
			if !ok {
				t.Fatal("peer not registered after learned-to-managed")
			}
			if wanted[0].Endpoint == nil || *wanted[0].Endpoint != pinnedEP {
				t.Fatal("caller spec endpoint was mutated")
			}
			if pinned[key] {
				t.Fatal("managed peer marked pinned")
			}
			assertCompleteReplacement(t, rec, key, allowed, &synth)
		})
	}

	t.Run("pinned-to-managed", func(t *testing.T) {
		mux := NewMuxBind(newFakeBind(51820, 8))
		rec := newRecordedWG()
		var state peerPathState
		initial := []admission.WireGuardPeer{makePeerSpec(4, allowed, &pinnedEP, false)}
		pinned, err := state.planAndApply(rec.actual(), initial, nil, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatalf("initial apply: %v", err)
		}
		key := wgtypes.Key(initial[0].PublicKey)
		if !pinned[key] {
			t.Fatal("initial pinned peer not tracked")
		}

		rec.resetCalls()
		wanted := []admission.WireGuardPeer{makePeerSpec(4, allowed, &pinnedEP, true)}
		pinned, err = state.planAndApply(rec.actual(), wanted, pinned, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatalf("transition apply: %v", err)
		}
		synth, ok := mux.peerSyntheticAddr(initial[0].PublicKey)
		if !ok {
			t.Fatal("peer not registered after pinned-to-managed")
		}
		if wanted[0].Endpoint == nil || *wanted[0].Endpoint != pinnedEP {
			t.Fatal("caller spec endpoint was mutated")
		}
		if pinned[key] {
			t.Fatal("managed peer marked pinned")
		}
		assertCompleteReplacement(t, rec, key, allowed, &synth)
	})
}

func TestPathManagedUnchangedNoOp(t *testing.T) {
	allowed := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.2/32"),
		netip.MustParsePrefix("fd00::2/128"),
	}
	reordered := []netip.Prefix{allowed[1], allowed[0]}
	ignoredEP := netip.MustParseAddrPort("192.0.2.9:4444")

	mux := NewMuxBind(newFakeBind(51820, 8))
	rec := newRecordedWG()
	var state peerPathState
	initial := []admission.WireGuardPeer{makePeerSpec(10, allowed, nil, true)}
	pinned, err := state.planAndApply(rec.actual(), initial, nil, mux, wgtypes.Config{}, rec.configure)
	if err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	synth1, ok := mux.peerSyntheticAddr(initial[0].PublicKey)
	if !ok {
		t.Fatal("peer not registered")
	}

	rec.resetCalls()
	again := []admission.WireGuardPeer{makePeerSpec(10, reordered, &ignoredEP, true)}
	if _, err := state.planAndApply(rec.actual(), again, pinned, mux, wgtypes.Config{}, rec.configure); err != nil {
		t.Fatalf("reapply: %v", err)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("unchanged managed peer issued %d configure calls, want 0", len(rec.calls))
	}
	synth2, ok := mux.peerSyntheticAddr(again[0].PublicKey)
	if !ok || synth1 != synth2 {
		t.Fatal("unchanged managed peer lost or changed synthetic endpoint")
	}
	if again[0].Endpoint == nil || *again[0].Endpoint != ignoredEP {
		t.Fatal("caller spec endpoint was mutated")
	}
}

func TestPathManagedDirectPeerConfigTransitions(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	realEP := netip.MustParseAddrPort("192.0.2.5:51820")
	synthEP := syntheticAddrForSlot(1)
	key := [KeySize]byte{0x42}
	wgKey := wgtypes.Key(key)
	ipNets := []net.IPNet{{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)}}

	cases := []struct {
		name        string
		actualEP    *net.UDPAddr
		want        admission.WireGuardPeer
		pinned      map[wgtypes.Key]bool
		prevManaged map[wgtypes.Key]bool
		wantOps     int
		wantRemove  bool
		wantEP      *netip.AddrPort
	}{
		{
			name:        "managed-to-pinned",
			actualEP:    net.UDPAddrFromAddrPort(synthEP),
			want:        admission.WireGuardPeer{PublicKey: key, AllowedIPs: allowed, Endpoint: &realEP, PathManaged: false},
			prevManaged: map[wgtypes.Key]bool{wgKey: true},
			wantOps:     2,
			wantRemove:  true,
			wantEP:      &realEP,
		},
		{
			name:        "managed-to-learned",
			actualEP:    net.UDPAddrFromAddrPort(synthEP),
			want:        admission.WireGuardPeer{PublicKey: key, AllowedIPs: allowed, Endpoint: nil, PathManaged: false},
			prevManaged: map[wgtypes.Key]bool{wgKey: true},
			wantOps:     2,
			wantRemove:  true,
			wantEP:      nil,
		},
		{
			name:       "learned-to-managed",
			actualEP:   nil,
			want:       admission.WireGuardPeer{PublicKey: key, AllowedIPs: allowed, Endpoint: &synthEP, PathManaged: true},
			wantOps:    2,
			wantRemove: true,
			wantEP:     &synthEP,
		},
		{
			name:       "pinned-to-managed",
			actualEP:   net.UDPAddrFromAddrPort(realEP),
			want:       admission.WireGuardPeer{PublicKey: key, AllowedIPs: allowed, Endpoint: &synthEP, PathManaged: true},
			pinned:     map[wgtypes.Key]bool{wgKey: true},
			wantOps:    2,
			wantRemove: true,
			wantEP:     &synthEP,
		},
		{
			name:        "managed-unchanged",
			actualEP:    net.UDPAddrFromAddrPort(synthEP),
			want:        admission.WireGuardPeer{PublicKey: key, AllowedIPs: allowed, Endpoint: &synthEP, PathManaged: true},
			prevManaged: map[wgtypes.Key]bool{wgKey: true},
			wantOps:     0,
		},
		{
			name:        "managed-retry-after-failed-replace",
			actualEP:    net.UDPAddrFromAddrPort(realEP),
			want:        admission.WireGuardPeer{PublicKey: key, AllowedIPs: allowed, Endpoint: &synthEP, PathManaged: true},
			prevManaged: map[wgtypes.Key]bool{wgKey: true},
			wantOps:     2,
			wantRemove:  true,
			wantEP:      &synthEP,
		},
		{
			name:        "managed-retry-with-nil-endpoint",
			actualEP:    nil,
			want:        admission.WireGuardPeer{PublicKey: key, AllowedIPs: allowed, Endpoint: &synthEP, PathManaged: true},
			prevManaged: map[wgtypes.Key]bool{wgKey: true},
			wantOps:     2,
			wantRemove:  true,
			wantEP:      &synthEP,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actual := []wgtypes.Peer{{PublicKey: wgKey, AllowedIPs: ipNets, Endpoint: tc.actualEP}}
			cfg := peerConfigWithManaged(actual, []admission.WireGuardPeer{tc.want}, tc.pinned, tc.prevManaged)
			if len(cfg.Peers) != tc.wantOps {
				t.Fatalf("ops=%d want=%d", len(cfg.Peers), tc.wantOps)
			}
			if tc.wantOps == 0 {
				return
			}
			if cfg.Peers[0].Remove != tc.wantRemove || cfg.Peers[1].Remove || !cfg.Peers[1].ReplaceAllowedIPs {
				t.Fatalf("unexpected remove/replace sequence")
			}
			if tc.wantEP == nil {
				if cfg.Peers[1].Endpoint != nil {
					t.Fatal("expected nil replacement endpoint")
				}
			} else if !udpAddrEqual(cfg.Peers[1].Endpoint, *tc.wantEP) {
				t.Fatal("replacement endpoint mismatch")
			}
		})
	}
}

func TestPathManagedFullExchange49(t *testing.T) {
	mux := NewMuxBind(newFakeBind(51820, 8))
	rec := newRecordedWG()
	var state peerPathState

	groupA := make49Peers(0xA0, 1, true)
	groupB := make49Peers(0xB0, 2, true)

	pinned, err := state.planAndApply(rec.actual(), groupA, nil, mux, wgtypes.Config{}, rec.configure)
	if err != nil {
		t.Fatalf("initial 49 apply: %v", err)
	}
	if len(rec.peers) != 49 {
		t.Fatalf("got %d peers in WG, want 49", len(rec.peers))
	}
	oldSlots := make(map[netip.AddrPort]bool, 49)
	for _, p := range groupA {
		ap, ok := mux.peerSyntheticAddr(p.PublicKey)
		if !ok {
			t.Fatal("groupA peer missing from MuxBind")
		}
		oldSlots[ap] = true
	}

	rec.resetCalls()
	var removedBeforeUnregister int
	rec.onCall = func(cfg wgtypes.Config) error {
		if len(rec.calls) == 1 {
			for _, pc := range cfg.Peers {
				if !pc.Remove {
					t.Fatal("first configure call of exchange must only remove retiring peers")
				}
				if _, ok := mux.peerSyntheticAddr(pc.PublicKey); ok {
					removedBeforeUnregister++
				}
			}
		} else {
			for _, p := range groupA {
				if _, ok := mux.peerSyntheticAddr(p.PublicKey); ok {
					t.Fatal("groupA peer still registered when groupB was configured")
				}
			}
		}
		return nil
	}

	if _, err := state.planAndApply(rec.actual(), groupB, pinned, mux, wgtypes.Config{}, rec.configure); err != nil {
		t.Fatalf("full exchange of 49 failed: %v", err)
	}
	if removedBeforeUnregister != 49 {
		t.Fatalf("removedBeforeUnregister=%d, want 49", removedBeforeUnregister)
	}
	if len(rec.calls) != 2 {
		t.Fatalf("expected 2 configure calls (remove then add), got %d", len(rec.calls))
	}
	for _, p := range groupA {
		if _, ok := mux.peerSyntheticAddr(p.PublicKey); ok {
			t.Fatal("groupA peer remained registered")
		}
		if _, ok := rec.peers[wgtypes.Key(p.PublicKey)]; ok {
			t.Fatal("groupA peer remained in WG")
		}
	}
	for _, p := range groupB {
		ap, ok := mux.peerSyntheticAddr(p.PublicKey)
		if !ok {
			t.Fatal("groupB peer missing from MuxBind")
		}
		if oldSlots[ap] {
			t.Fatal("synthetic slot was reused across exchange")
		}
		got, ok := rec.peers[wgtypes.Key(p.PublicKey)]
		if !ok || !udpAddrEqual(got.Endpoint, ap) {
			t.Fatal("groupB peer missing or endpoint mismatch in WG")
		}
	}
	if _, err := resolveManagedForVerify(mux, groupB); err != nil {
		t.Fatalf("resolveManagedForVerify(groupB): %v", err)
	}
}

func TestPathManagedFailureRecoveryAndNewBind(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	allowed2 := []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}
	pinnedEP := netip.MustParseAddrPort("192.0.2.5:51820")
	boom := errors.New("injected failure")

	t.Run("retire-wg-failure", func(t *testing.T) {
		mux := NewMuxBind(newFakeBind(51820, 8))
		rec := newRecordedWG()
		var state peerPathState
		groupA := []admission.WireGuardPeer{makePeerSpec(1, allowed, nil, true)}
		pinned, err := state.planAndApply(rec.actual(), groupA, nil, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatal(err)
		}

		rec.onCall = func(wgtypes.Config) error { return boom }
		if _, err := state.planAndApply(rec.actual(), nil, pinned, mux, wgtypes.Config{}, rec.configure); !errors.Is(err, boom) {
			t.Fatalf("err=%v, want boom", err)
		}
		if _, ok := mux.peerSyntheticAddr(groupA[0].PublicKey); !ok {
			t.Fatal("peer unregistered even though WireGuard removal failed")
		}

		rec.onCall = nil
		if _, err := state.planAndApply(rec.actual(), nil, pinned, mux, wgtypes.Config{}, rec.configure); err != nil {
			t.Fatalf("cleanup apply failed: %v", err)
		}
		if _, ok := mux.peerSyntheticAddr(groupA[0].PublicKey); ok {
			t.Fatal("peer still registered after cleanup apply")
		}
		if len(rec.peers) != 0 {
			t.Fatal("peer remained in WG after cleanup apply")
		}
	})

	t.Run("register-failure-rollback", func(t *testing.T) {
		mux := NewMuxBind(newFakeBind(51820, 8))
		external := [KeySize]byte{0xee}
		if _, err := mux.RegisterPeerPath(external); err != nil {
			t.Fatal(err)
		}
		rec := newRecordedWG()
		var state peerPathState
		group49 := make49Peers(0xC0, 3, true)
		if _, err := state.planAndApply(rec.actual(), group49, nil, mux, wgtypes.Config{}, rec.configure); !errors.Is(err, ErrTooManyPeerPaths) {
			t.Fatalf("err=%v, want ErrTooManyPeerPaths", err)
		}
		if len(rec.calls) != 0 {
			t.Fatal("WireGuard configured despite registration failure")
		}
		if len(state.managed) != 0 {
			t.Fatalf("state.managed has %d entries after rollback, want 0", len(state.managed))
		}
		for _, p := range group49 {
			if _, ok := mux.peerSyntheticAddr(p.PublicKey); ok {
				t.Fatal("rolled-back peer remained registered")
			}
			if p.Endpoint != nil {
				t.Fatal("caller spec mutated on failed register")
			}
		}
		if _, ok := mux.peerSyntheticAddr(external); !ok {
			t.Fatal("external registration was removed by rollback")
		}
	})

	t.Run("add-wg-failure-cleanup", func(t *testing.T) {
		mux := NewMuxBind(newFakeBind(51820, 8))
		rec := newRecordedWG()
		var state peerPathState
		groupA := []admission.WireGuardPeer{makePeerSpec(5, allowed, nil, true)}
		pinned, err := state.planAndApply(rec.actual(), groupA, nil, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatal(err)
		}

		groupB := []admission.WireGuardPeer{makePeerSpec(6, allowed2, nil, true)}
		rec.onCall = func(cfg wgtypes.Config) error {
			for _, pc := range cfg.Peers {
				if !pc.Remove {
					return boom
				}
			}
			return nil
		}
		if _, err := state.planAndApply(rec.actual(), groupB, pinned, mux, wgtypes.Config{}, rec.configure); !errors.Is(err, boom) {
			t.Fatalf("err=%v, want boom", err)
		}
		if _, ok := mux.peerSyntheticAddr(groupA[0].PublicKey); ok {
			t.Fatal("groupA stayed registered after removal")
		}
		if _, ok := mux.peerSyntheticAddr(groupB[0].PublicKey); !ok {
			t.Fatal("groupB must stay registered when WG configure outcome is unknown")
		}

		rec.onCall = nil
		if _, err := state.planAndApply(rec.actual(), nil, pinned, mux, wgtypes.Config{}, rec.configure); err != nil {
			t.Fatalf("cleanup apply failed: %v", err)
		}
		if _, ok := mux.peerSyntheticAddr(groupB[0].PublicKey); ok {
			t.Fatal("groupB was not cleaned up by next apply")
		}
		if len(state.managed) != 0 {
			t.Fatal("state.managed not empty after cleanup")
		}
	})

	t.Run("pinned-to-managed-wg-failure-retry", func(t *testing.T) {
		mux := NewMuxBind(newFakeBind(51820, 8))
		rec := newRecordedWG()
		var state peerPathState
		initial := []admission.WireGuardPeer{makePeerSpec(7, allowed, &pinnedEP, false)}
		pinned, err := state.planAndApply(rec.actual(), initial, nil, mux, wgtypes.Config{}, rec.configure)
		if err != nil {
			t.Fatal(err)
		}
		wanted := []admission.WireGuardPeer{makePeerSpec(7, allowed, &pinnedEP, true)}
		rec.onCall = func(wgtypes.Config) error { return boom }
		if _, err := state.planAndApply(rec.actual(), wanted, pinned, mux, wgtypes.Config{}, rec.configure); !errors.Is(err, boom) {
			t.Fatalf("err=%v, want boom", err)
		}

		rec.resetCalls()
		rec.onCall = nil
		if _, err := state.planAndApply(rec.actual(), wanted, pinned, mux, wgtypes.Config{}, rec.configure); err != nil {
			t.Fatalf("retry apply failed: %v", err)
		}
		synth, ok := mux.peerSyntheticAddr(wanted[0].PublicKey)
		if !ok {
			t.Fatal("peer missing from MuxBind after retry")
		}
		assertCompleteReplacement(t, rec, wgtypes.Key(wanted[0].PublicKey), allowed, &synth)
	})

	t.Run("new-muxbind-starts-empty", func(t *testing.T) {
		mux1 := NewMuxBind(newFakeBind(51820, 8))
		mux2 := NewMuxBind(newFakeBind(51821, 8))
		rec1 := newRecordedWG()
		rec2 := newRecordedWG()
		var state peerPathState

		groupA := []admission.WireGuardPeer{makePeerSpec(8, allowed, nil, true)}
		if _, err := state.planAndApply(rec1.actual(), groupA, nil, mux1, wgtypes.Config{}, rec1.configure); err != nil {
			t.Fatal(err)
		}
		groupB := []admission.WireGuardPeer{makePeerSpec(9, allowed2, nil, true)}
		if _, err := state.planAndApply(rec2.actual(), groupB, nil, mux2, wgtypes.Config{}, rec2.configure); err != nil {
			t.Fatal(err)
		}
		if _, ok := mux1.peerSyntheticAddr(groupA[0].PublicKey); !ok {
			t.Fatal("old MuxBind registration touched when switching device")
		}
		if _, ok := mux2.peerSyntheticAddr(groupB[0].PublicKey); !ok {
			t.Fatal("new MuxBind missing peer registration")
		}
		if len(state.managed) != 1 || !state.managed[wgtypes.Key(groupB[0].PublicKey)] {
			t.Fatal("state.managed retained peers from previous MuxBind")
		}
	})
}

func TestPathManagedVerifyAndSupportRefusal(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	ignoredEP := netip.MustParseAddrPort("192.0.2.5:51820")
	managed := []admission.WireGuardPeer{makePeerSpec(11, allowed, &ignoredEP, true)}
	unmanaged := []admission.WireGuardPeer{makePeerSpec(12, allowed, &ignoredEP, false)}
	mux := NewMuxBind(newFakeBind(51820, 8))

	if err := checkPathManagedSupport(BackendKernel, nil, managed); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("kernel+nil: %v", err)
	}
	if err := checkPathManagedSupport(BackendKernel, mux, managed); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("kernel+mux: %v", err)
	}
	if err := checkPathManagedSupport(BackendUserspace, nil, managed); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("userspace+nil: %v", err)
	}
	if err := checkPathManagedSupport(BackendKernel, nil, unmanaged); err != nil {
		t.Fatalf("unmanaged on kernel refused: %v", err)
	}
	if err := checkPathManagedSupport(BackendUserspace, nil, unmanaged); err != nil {
		t.Fatalf("unmanaged on userspace+nil refused: %v", err)
	}
	if err := checkPathManagedSupport(BackendUserspace, mux, managed); err != nil {
		t.Fatalf("managed on userspace+mux refused: %v", err)
	}

	// Verify must fail without registering an unregistered path-managed peer.
	if _, err := resolveManagedForVerify(mux, managed); !errors.Is(err, ErrVerificationMismatch) {
		t.Fatalf("unregistered verify err=%v, want ErrVerificationMismatch", err)
	}
	if _, ok := mux.peerSyntheticAddr(managed[0].PublicKey); ok {
		t.Fatal("resolveManagedForVerify registered peer")
	}

	// After registration, Verify returns the synthetic address and ignores Endpoint.
	synth, err := mux.RegisterPeerPath(managed[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveManagedForVerify(mux, managed)
	if err != nil {
		t.Fatalf("registered verify err=%v", err)
	}
	if resolved[0].Endpoint == nil || *resolved[0].Endpoint != synth {
		t.Fatal("resolveManagedForVerify did not return synthetic endpoint")
	}
	if managed[0].Endpoint == nil || *managed[0].Endpoint != ignoredEP {
		t.Fatal("resolveManagedForVerify mutated caller spec")
	}

	var nilMgr *Manager
	if nilMgr.SupportsPeerPaths() {
		t.Fatal("nil Manager must not report SupportsPeerPaths")
	}
}
