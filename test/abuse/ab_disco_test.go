package abuse

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	probe "github.com/zed378/zedhub/internal/agent/disco"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/disco"
)

func TestAB06_Disco_ForgedReplayedReflectedProbesConfirmNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDiscoRig(t)
		other := discoIdentity(t)
		otherID := newID(t).String()
		r.SetPeers(abCtrlNetUUID, abCtrlNodeUUID, []probe.Peer{
			{NodeID: abCtrlPeerUUID, DiscoPublicKey: r.peer.PublicKeys().Disco},
			{NodeID: otherID, DiscoPublicKey: other.PublicKeys().Disco},
		})
		pair := r.pair(t, r.peer, abCtrlNetUUID, abCtrlPeerUUID)
		seal := func(k disco.PairKeys, p disco.Plaintext) []byte {
			t.Helper()
			wire, err := k.Seal(p)
			discoOK(t, err)
			return wire[:]
		}
		discoOK(t, r.SendPing(t.Context(), abCtrlPeerUUID, discoAddr))
		sent := r.take(t)
		ping, err := pair.Open(sent)
		discoOK(t, err)
		if ping.Type != disco.MessagePing {
			t.Fatal("expected encrypted Ping")
		}
		pong := ping
		pong.Type = disco.MessagePong
		pong.Observed = netip.MustParseAddrPort("203.0.113.7:51820")
		valid := seal(pair, pong)
		for _, msg := range []disco.Plaintext{ping, pong} {
			bad := seal(pair, msg)
			bad[len(bad)-1] ^= 1
			r.receive(t, discoAddr, bad, 0)
		}
		r.receive(t, discoAddr, sent, 0)
		reflected := bytes.Clone(sent)
		copy(reflected[6:disco.HeaderBytes], valid[6:disco.HeaderBytes])
		r.receive(t, discoAddr, reflected, 0)
		wrongNet := r.pair(t, r.peer, newID(t).String(), abCtrlPeerUUID)
		r.receive(t, discoAddr, seal(wrongNet, pong), 0)
		wrongPeer := r.pair(t, other, abCtrlNetUUID, otherID)
		r.receive(t, discoAddr, seal(wrongPeer, pong), 0)
		r.receive(t, netip.MustParseAddrPort("192.0.2.82:41641"), valid, 0)
		unsolicited := pong
		unsolicited.TxID[0] ^= 1
		r.receive(t, discoAddr, seal(pair, unsolicited), 0)
		if got := r.Stats(); got.DroppedUnknown != 1 || got.DroppedAuthFailed != 4 || got.DroppedMismatch != 3 {
			t.Fatal("negative probes did not reach the expected validation stages")
		}
		if r.HandleHint(newID(t).String()) || len(r.Hints()) != 0 || !r.HandleHint(abCtrlPeerUUID) {
			t.Fatal("incorrect hint admission")
		}
		incoming := seal(pair, ping)
		r.receive(t, discoAddr, incoming, 1)
		reply, err := pair.Open(r.take(t))
		discoOK(t, err)
		if reply.Type != disco.MessagePong || reply.TxID != ping.TxID || reply.Observed != discoAddr {
			t.Fatal("incorrect Pong")
		}
		r.receive(t, discoAddr, incoming, 0)
		if r.Stats().DroppedReplay != 1 {
			t.Fatal("duplicate Ping not counted")
		}

		// AB-06: the rejected replies must not consume the real pending probe.
		r.inject(t, discoAddr, valid)
		r.drain(t)
		if len(r.Confirmations()) != 1 {
			t.Fatal("matching Pong did not confirm exactly once")
		}
		if c := <-r.Confirmations(); c.Remote != discoAddr || c.PeerNodeID != abCtrlPeerUUID || c.LocalPort != r.mux.Port() {
			t.Fatal("wrong confirmation binding")
		}
		r.inject(t, discoAddr, valid)
		r.drain(t)
		if len(r.Confirmations()) != 0 || r.Stats().Confirmed != 1 || r.Stats().DroppedMismatch != 4 || len(r.bind.sent) != 0 {
			t.Fatal("replayed Pong was not discarded")
		}
		r.checkPath(t)
		r.restart(t)
		r.receive(t, discoAddr, valid, 0)
		r.receive(t, discoAddr, incoming, 1)
		r.take(t)
		r.receive(t, discoAddr, incoming, 0)
	})
}

func TestAB07_Disco_FloodBoundsAndAmplification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDiscoRig(t)
		pair := r.pair(t, r.peer, abCtrlNetUUID, abCtrlPeerUUID)
		msg := disco.Plaintext{Type: disco.MessagePing, TxID: disco.TransactionID{1}, SenderBootEpoch: 2, ProbeSeq: 1}
		good, err := pair.Seal(msg)
		discoOK(t, err)
		for _, bad := range [][]byte{[]byte("ZHD1"), append([]byte("ZHD1"), make([]byte, 122)...), good[:125], append(good[:], 1)} {
			r.inject(t, discoAddr, bad)
			if len(r.mux.DiscoPackets()) != 0 || len(r.bind.sent) != 0 {
				t.Fatal("bad framing reached queue or generated traffic")
			}
		}
		unknown := good
		pub := discoIdentity(t).PublicKeys().Disco
		copy(unknown[6:disco.HeaderBytes], pub[:])
		for range 16 {
			r.inject(t, discoAddr, unknown[:])
		}
		returned := make(chan bool, 1)
		go func() { returned <- r.mixedBatch(discoAddr, good[:]) }()
		select {
		case ok := <-returned:
			if !ok {
				t.Fatal("WireGuard packet lost at capacity")
			}
		case <-time.After(time.Second):
			t.Fatal("full probe queue blocked WireGuard receive")
		}
		if cap(r.mux.DiscoPackets()) != 16 || len(r.mux.DiscoPackets()) != 16 || r.mux.DroppedDisco() != 1 {
			t.Fatal("queue did not drop newest at capacity")
		}
		r.drain(t)
		for i := range 1024 {
			binary.BigEndian.PutUint32(unknown[6:10], uint32(i))
			r.inject(t, discoAddr, unknown[:])
			if i%16 == 15 {
				r.drain(t)
			}
		}
		if r.local.calls.Load() != 1 || r.Stats().DroppedUnknown != 1040 || len(r.bind.sent) != 0 {
			t.Fatal("unknown keys caused derivation, traffic, or consumed source budget")
		}
		r.receive(t, discoAddr, good[:], 1)
		reply := r.take(t)
		pong, err := pair.Open(reply)
		discoOK(t, err)
		if len(reply) > len(good) || pong.Type != disco.MessagePong || pong.TxID != msg.TxID || pong.Observed != discoAddr {
			t.Fatal("amplified or unrelated reply")
		}

		forged := good
		forged[125] ^= 1
		addr := netip.MustParseAddr("2001:db8:1::1")
		for range 64 {
			r.receive(t, netip.AddrPortFrom(addr, 1234), forged[:], 0)
			addr = addr.Next()
		}
		if s := r.Stats(); s.DroppedAuthFailed != 40 || s.DroppedRateLimit != 24 {
			t.Fatal("rotating IPv6 addresses escaped the /64 budget")
		}
		// AB-07: the exhausted prefix must be evicted after 4096 other prefixes.
		// Two virtual milliseconds refill one global token, but no whole source token.
		ip := netip.MustParseAddr("2001:db8:2::1").As16()
		for i := range 4096 {
			binary.BigEndian.PutUint16(ip[6:8], uint16(i))
			r.inject(t, netip.AddrPortFrom(netip.AddrFrom16(ip), 1234), forged[:])
			if i%16 == 15 {
				r.drain(t)
			}
		}
		const remaining = 1000 - 1 - 40 // AB-07: one valid Ping and the IPv6 burst.
		if s := r.Stats(); s.DroppedAuthFailed != 40+remaining || s.DroppedRateLimit != 24+4096-remaining {
			t.Fatal("global allowance or receive accounting changed")
		}
		<-time.After(2 * time.Millisecond)
		r.receive(t, netip.AddrPortFrom(addr, 1234), forged[:], 0)
		if r.Stats().DroppedAuthFailed != 1000 || r.local.calls.Load() != 1 {
			t.Fatal("source table exceeded its cap or re-derived a peer key")
		}

		peers := make([]probe.Peer, 9)
		for i := range peers {
			peers[i] = probe.Peer{NodeID: newID(t).String(), DiscoPublicKey: discoIdentity(t).PublicKeys().Disco}
		}
		r.SetPeers(abCtrlNetUUID, abCtrlNodeUUID, peers)
		for _, peer := range peers[:8] {
			for range 4 {
				discoOK(t, r.SendPing(t.Context(), peer.NodeID, discoAddr))
				r.take(t)
			}
			if !errors.Is(r.SendPing(t.Context(), peer.NodeID, discoAddr), probe.ErrProbeLimit) || len(r.bind.sent) != 0 {
				t.Fatal("per-peer pending limit exceeded")
			}
		}
		if !errors.Is(r.SendPing(t.Context(), peers[8].NodeID, discoAddr), probe.ErrProbeLimit) || len(r.bind.sent) != 0 {
			t.Fatal("global pending limit exceeded")
		}
	})
}

func TestAB10_Disco_NoUnauthenticatedOrPlaintextFallback(t *testing.T) {
	h := newDiscoController(t)
	network := h.netA.NetworkID
	a, b := h.enroll(t, network), h.enroll(t, network)
	createNetmapTestGrant(t, h.repo, network, a.id, b.id, h.clock.Now().Unix())
	modern := h.connect(t, b, 1)
	legacyPeer := modern.AuthorizedPeers()
	if len(legacyPeer) != 1 || legacyPeer[0].NodeID != a.id.String() || legacyPeer[0].DiscoPublicKey != ([32]byte{}) {
		t.Fatal("unregistered peer gained a discovery key on 1.1")
	}
	old := h.connect(t, a, 0)
	env := discoNext(t, old, old.views)
	if env.GetProtocolMinor() != 0 || len(env.GetSnapshot().GetPeers()) != 1 || len(env.GetSnapshot().GetPeers()[0].GetDiscoPublicKey()) != 0 {
		t.Fatal("1.0 snapshot exposed disco material")
	}
	peers := old.AuthorizedPeers()
	if len(peers) != 1 || peers[0].NodeID != b.id.String() || peers[0].DiscoPublicKey != ([32]byte{}) {
		t.Fatal("missing key did not stay absent")
	}
	if !errors.Is(old.client.RequestCallMeMaybe(h.ctx, b.id.String()), agentctl.ErrDiscoUnavailable) {
		t.Fatal("1.0 client admitted a hint request")
	}
	discoOK(t, modern.client.RequestCallMeMaybe(h.ctx, a.id.String()))
	h.disable(t, b)
	discoOK(t, h.hub.PollOnce(h.ctx))
	delta := discoNext(t, old, old.views)
	if delta.GetProtocolMinor() != 0 || len(delta.GetDelta().GetRemovePeerIds()) != 1 || len(old.answers)+len(old.hints) != 0 {
		t.Fatal("1.0 stream received a disco message or lost its ordinary update")
	}
	synctest.Test(t, func(t *testing.T) {
		r := newDiscoRig(t)
		for _, peer := range []probe.Peer{
			{NodeID: peers[0].NodeID, DiscoPublicKey: peers[0].DiscoPublicKey},
			{NodeID: legacyPeer[0].NodeID, DiscoPublicKey: legacyPeer[0].DiscoPublicKey},
		} {
			r.SetPeers(abCtrlNetUUID, abCtrlNodeUUID, []probe.Peer{peer})
			if !errors.Is(r.SendPing(t.Context(), peer.NodeID, discoAddr), probe.ErrUnknownPeer) || len(r.bind.sent) != 0 {
				t.Fatal("peer without a key received a probe")
			}
		}
		r.checkPath(t)
		r.restart(t)
		pair := r.pair(t, r.peer, abCtrlNetUUID, abCtrlPeerUUID)
		r.bind.fail = errors.New("send refused")
		if !errors.Is(r.SendPing(t.Context(), abCtrlPeerUUID, discoAddr), probe.ErrSendFailed) {
			t.Fatal("lost send failure")
		}
		msg, err := pair.Open(r.take(t))
		discoOK(t, err)
		msg.Type = disco.MessagePong
		late, err := pair.Seal(msg)
		discoOK(t, err)
		r.bind.fail = nil
		r.receive(t, discoAddr, late[:], 0)
		discoOK(t, r.SendPing(t.Context(), abCtrlPeerUUID, discoAddr))
		msg, err = pair.Open(r.take(t))
		discoOK(t, err)
		msg.Type = disco.MessagePong
		late, err = pair.Seal(msg)
		discoOK(t, err)
		<-time.After(probe.ProbeTimeout + time.Millisecond)
		r.receive(t, discoAddr, late[:], 0)
		if r.Stats().DroppedMismatch != 2 {
			t.Fatal("failed or expired probe remained live")
		}
	})
}

func TestAB12_DiscoKey_OnlyAuthorizedPeers(t *testing.T) {
	h := newDiscoController(t)
	network := h.netA.NetworkID
	a, b, c, d := h.enroll(t, network), h.enroll(t, network), h.enroll(t, network), h.enroll(t, h.netB.NetworkID)
	now := h.clock.Now().Unix()
	createNetmapTestGrant(t, h.repo, network, a.id, b.id, now)
	cb := h.connect(t, b, 1)
	ca := h.connect(t, a, 1)
	for _, node := range []discoNode{c, d} {
		isolated := h.connect(t, node, 1)
		if len(discoNext(t, isolated, isolated.views).GetSnapshot().GetPeers()) != 0 || len(isolated.AuthorizedPeers()) != 0 {
			t.Fatal("ungranted or foreign peer received a key")
		}
	}
	discoOK(t, h.hub.PollOnce(h.ctx))
	check := func(client *discoClient, peer discoNode) {
		t.Helper()
		peers := client.AuthorizedPeers()
		if len(peers) != 1 || peers[0].NodeID != peer.id.String() || peers[0].DiscoPublicKey != peer.identity.PublicKeys().Disco {
			t.Fatal("incorrect installed disco key or peer visibility")
		}
	}
	first := discoNext(t, ca, ca.views)
	key := b.identity.PublicKeys().Disco
	if len(first.GetSnapshot().GetPeers()) != 1 || !bytes.Equal(first.GetSnapshot().GetPeers()[0].GetDiscoPublicKey(), key[:]) {
		t.Fatal("wrong key on 1.1 stream")
	}
	check(ca, b)
	before := discoNext(t, cb, cb.views).GetSnapshot().GetPeers()
	after := discoNext(t, cb, cb.views).GetDelta().GetUpsertPeers()
	registered := a.identity.PublicKeys().Disco
	if len(before) != 1 || len(before[0].GetDiscoPublicKey()) != 0 || len(after) != 1 || !bytes.Equal(after[0].GetDiscoPublicKey(), registered[:]) {
		t.Fatal("registration did not backfill the reciprocal view")
	}
	check(cb, a)

	// AB-12: use the installed key to authenticate a real outbound probe. The
	// same manager must lose both probe and hint admission on withdrawal.
	bind := &discoBind{sent: make(chan discoSend, 4)}
	mux := wg.NewMuxBind(bind)
	_, _, err := mux.Open(51820)
	discoOK(t, err)
	defer func() { _ = mux.Close() }()
	manager, err := probe.New(mux, nil, a.identity, ca.client)
	discoOK(t, err)
	defer manager.Close()
	install := func() {
		var peers []probe.Peer
		for _, p := range ca.AuthorizedPeers() {
			peers = append(peers, probe.Peer{NodeID: p.NodeID, DiscoPublicKey: p.DiscoPublicKey})
		}
		manager.SetPeers(network.String(), a.id.String(), peers)
	}
	install()
	discoOK(t, manager.SendPing(h.ctx, b.id.String(), discoAddr))
	remote, err := b.identity.DeriveDiscoPairKeys(network.String(), b.id.String(), a.id.String(), registered)
	discoOK(t, err)
	defer remote.Clear()
	if len(bind.sent) != 1 {
		t.Fatal("expected one probe for granted peer")
	}
	if ping, err := remote.Open((<-bind.sent).data); err != nil || ping.Type != disco.MessagePing {
		t.Fatal("registered peer could not authenticate probe")
	}
	discoOK(t, manager.RequestCallMeMaybe(h.ctx, b.id.String()))
	if discoNext(t, cb, cb.hints) != a.id.String() {
		t.Fatal("hint source differs from probe sender")
	}
	refused := func() {
		t.Helper()
		install()
		if !errors.Is(manager.SendPing(h.ctx, b.id.String(), discoAddr), probe.ErrUnknownPeer) || manager.HandleHint(b.id.String()) || len(bind.sent) != 0 {
			t.Fatal("withdrawn peer still admitted for probing or hints")
		}
	}
	discoOK(t, h.repo.DeleteEchoGrant(h.ctx, store.DeleteEchoGrantParams{NetworkID: network, SourceNodeID: a.id, DestNodeID: b.id, NowUnix: now, Audit: auditFor("grant.delete", "echo_grant", nil, now)}))
	discoOK(t, h.hub.PollOnce(h.ctx))
	removed := func(client *discoClient, peer discoNode) {
		t.Helper()
		delta := discoNext(t, client, client.views).GetDelta()
		if len(delta.GetRemovePeerIds()) != 1 || delta.GetRemovePeerIds()[0] != peer.id.String() || len(delta.GetUpsertPeers()) != 0 || len(client.AuthorizedPeers()) != 0 {
			t.Fatal("withdrawn peer retained in netmap")
		}
	}
	removed(ca, b)
	removed(cb, a)
	refused()
	createNetmapTestGrant(t, h.repo, network, a.id, b.id, now)
	discoOK(t, h.hub.PollOnce(h.ctx))
	discoNext(t, ca, ca.views)
	check(ca, b)
	install()
	if !manager.HandleHint(b.id.String()) {
		t.Fatal("renewed grant did not restore peer")
	}
	h.disable(t, b)
	discoOK(t, h.hub.PollOnce(h.ctx))
	removed(ca, b)
	refused()
	if len(manager.Hints()) != 0 {
		t.Fatal("disabled peer's queued hint survived withdrawal")
	}
}

func TestAB12_CallMeMaybe_UniformDeniedResponse(t *testing.T) {
	h := newDiscoController(t)
	network := h.netA.NetworkID
	a, b := h.enroll(t, network), h.enroll(t, network)
	ungranted, foreign := h.enroll(t, network), h.enroll(t, h.netB.NetworkID)
	offline, disabled := h.enroll(t, network), h.enroll(t, network)
	for _, node := range []discoNode{b, offline, disabled} {
		createNetmapTestGrant(t, h.repo, network, a.id, node.id, h.clock.Now().Unix())
	}
	h.disable(t, disabled)
	target := h.connect(t, b, 1)
	local := h.subscribe(t, ungranted)
	cross := h.subscribe(t, foreign)
	sender := h.subscribe(t, a)
	unknown := newID(t)
	for _, id := range []store.ID{unknown, ungranted.id, disabled.id, foreign.id, offline.id, b.id} {
		discoCall(t, sender, id)
	}
	if discoNext(t, target, target.hints) != a.id.String() {
		t.Fatal("delivered hint did not name the authenticated sender")
	}
	// AB-12: require an ordinary round trip on both denied streams, rather than
	// treating a timed-out or closed receiver as evidence of non-delivery.
	discoCall(t, local, unknown)
	discoCall(t, cross, unknown)
	discoCall(t, sender, b.id)
	if discoNext(t, target, target.hints) != a.id.String() {
		t.Fatal("missing second authorized hint")
	}
	discoCall(t, sender, b.id)
	discoCall(t, local, unknown)
	discoCall(t, cross, unknown)
	select {
	case <-target.hints:
		t.Fatal("hint burst limit exceeded")
	case <-target.done:
		t.Fatal("target stream closed during hint burst")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestAB21_Disco_NoSecretsOrIdentifiersInLogsOrErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDiscoRig(t)
		// AB-21: compute both canaries from the synthetic remote end. No access to
		// the agent's private identity or opaque key internals is needed.
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		discoOK(t, err)
		peer := [32]byte(private.PublicKey().Bytes())
		local := r.local.PublicKeys().Disco
		public, err := ecdh.X25519().NewPublicKey(local[:])
		discoOK(t, err)
		shared, err := private.ECDH(public)
		discoOK(t, err)
		r.SetPeers(abCtrlNetUUID, abCtrlNodeUUID, []probe.Peer{{NodeID: abCtrlPeerUUID, DiscoPublicKey: peer}})
		pair, err := r.local.Identity.DeriveDiscoPairKeys(abCtrlNetUUID, abCtrlNodeUUID, abCtrlPeerUUID, peer)
		discoOK(t, err)
		defer pair.Clear()
		dir := disco.Context{NetworkID: abCtrlNetUUID, SenderNodeID: abCtrlPeerUUID, ReceiverNodeID: abCtrlNodeUUID, SenderDiscoPubKey: peer, ReceiverDiscoPubKey: local}
		remote, err := disco.DerivePairKeys(shared, dir)
		discoOK(t, err)
		defer remote.Clear()
		discoOK(t, r.SendPing(t.Context(), abCtrlPeerUUID, discoAddr))
		packet := r.take(t)
		pt, err := remote.Open(packet)
		discoOK(t, err)
		canaries := [][]byte{
			private.Bytes(), shared, peer[:], local[:], pt.TxID[:],
			packet[disco.HeaderBytes : disco.HeaderBytes+disco.NonceBytes],
			[]byte(abCtrlNetUUID), []byte(abCtrlNodeUUID), []byte(abCtrlPeerUUID), []byte(discoAddr.Addr().String()),
		}
		for _, ctx := range []disco.Context{dir, dir.Reverse()} {
			info, err := disco.BuildInfo(ctx)
			discoOK(t, err)
			raw, err := hkdf.Key(sha256.New, shared, []byte("zedhub.disco.v1/key-salt/v1"), string(info[:]), 32)
			discoOK(t, err)
			canaries = append(canaries, raw)
		}
		r.bind.fail = fmt.Errorf("%s %s %x", abCtrlPeerUUID, discoAddr, private.Bytes())
		sendErr := r.SendPing(t.Context(), abCtrlPeerUUID, discoAddr)
		unknownErr := r.SendPing(t.Context(), abCtrlNetUUID, discoAddr)
		_, authErr := pair.Open(packet)
		if !errors.Is(sendErr, probe.ErrSendFailed) || !errors.Is(unknownErr, probe.ErrUnknownPeer) || authErr == nil {
			t.Fatal("missing expected diagnostic errors")
		}
		var out bytes.Buffer
		log := slog.New(slog.NewJSONHandler(&out, nil))
		fmt.Fprintf(&out, "%p %p %p %p\n", r.Manager, r.local.Identity, &pair, &remote)
		for _, value := range []any{r.Manager, r.local.Identity, pair, &pair, pair.Send(), pair.Recv(), remote, sendErr, unknownErr, authErr, r.Stats()} {
			log.Info("probe", "value", value)
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%b", "%o", "%O", "%c", "%U", "%t", "%f", "%g", "%e", "%T"} {
				text := fmt.Sprintf(verb, value)
				if _, sensitive := value.(fmt.Formatter); sensitive && verb != "%T" && text != diag.Redacted {
					t.Fatalf("non-redacted %T with %s", value, verb)
				}
				out.WriteString(text + "\n")
			}
		}
		if diag.ScanForSecretPatterns(t.Context(), bytes.NewReader(out.Bytes())) != nil {
			t.Fatal("secret pattern in diagnostics")
		}
		for i, raw := range canaries {
			for _, s := range []string{string(raw), fmt.Sprintf("%x", raw), fmt.Sprintf("%X", raw), fmt.Sprintf("%v", raw), fmt.Sprintf("%#v", raw), base64.StdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw)} {
				if bytes.Contains(out.Bytes(), []byte(s)) {
					t.Fatalf("sensitive canary index %d in diagnostics", i)
				}
			}
		}
	})
}
