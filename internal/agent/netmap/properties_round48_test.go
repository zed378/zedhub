package netmap

import (
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// ADR-030/AB-04/AB-12: bounded wire deltas must replace/remove deterministically
// without mutating the prior view or retaining aliases to untrusted messages.
func FuzzNetmapDeltaProperties(f *testing.F) {
	seed := peerViewSnapshot()
	peer := seed.GetSnapshot().GetPeers()[0]
	for _, delta := range []*controlv1.NetmapDelta{
		{},
		{UpsertPeers: []*controlv1.PeerView{peer}},
		{RemovePeerIds: []string{peer.GetNodeId()}},
		{SelfUpdate: seed.GetSnapshot().GetSelf(), FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true}},
	} {
		env := proto.Clone(seed).(*controlv1.NetmapEnvelope)
		env.Seq, env.BaseSeq = 2, 1
		env.LeaseIssuedUnixS, env.LeaseExpiresUnixS = 0, 0
		env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: delta}
		raw, err := proto.Marshal(env)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add([]byte{0xff})
	f.Add(make([]byte, controlproto.MaxControlMessageBytes+1))
	f.Fuzz(func(t *testing.T, raw []byte) {
		env, err := controlproto.DecodeNetmapEnvelope(raw)
		if err != nil || env.GetDelta() == nil {
			return
		}
		baseEnv := peerViewSnapshot()
		base := baseEnv.GetSnapshot()
		before := proto.Clone(base)
		delta := env.GetDelta()
		deltaBefore := proto.Clone(delta)
		var key [controlproto.WireGuardPublicKeySize]byte
		copy(key[:], base.GetSelf().GetNodePublicKey())
		first, err := materializeDelta(base, delta, baseEnv.GetNetworkId(), baseEnv.GetRecipientNodeId(), key)
		if !proto.Equal(base, before) || !proto.Equal(delta, deltaBefore) {
			t.Fatal("delta materialization mutated an input, including on rejection")
		}
		if err != nil {
			return
		}
		second, err := materializeDelta(first, delta, baseEnv.GetNetworkId(), baseEnv.GetRecipientNodeId(), key)
		if err != nil || !proto.Equal(first, second) {
			t.Fatal("repeated delta changed the effective view")
		}
		first.Self.NodePublicKey[0] ^= 0xff
		for _, peer := range first.GetPeers() {
			peer.NodePublicKey[0] ^= 0xff
			peer.AllowedIps[0] = "192.0.2.1/32"
		}
		for _, grant := range first.GetInboundGrants() {
			grant.SourceNodeId = "changed"
		}
		if !proto.Equal(base, before) || !proto.Equal(delta, deltaBefore) {
			t.Fatal("effective view aliases an input message")
		}
	})
}

// ADR-045/AB-13: use arbitrary-precision seconds as an independent oracle so
// signed subtraction or duration overflow cannot silently extend authority.
func FuzzNetmapLeaseBounds(f *testing.F) {
	f.Add(int64(1500), int64(1000), int64(2000), int64(5000))
	f.Add(int64(math.MinInt64), int64(1), int64(math.MaxInt64), int64(math.MaxInt64))
	f.Add(int64(math.MaxInt64), int64(1000), int64(2000), int64(5000))
	f.Add(int64(1500), int64(1000), int64(2000), int64(1800))
	f.Add(int64(0), int64(0), int64(0), int64(0))
	f.Fuzz(func(t *testing.T, wall, issued, expires, keyExpires int64) {
		now := time.Unix(1500, 0)
		ttl, deadline, err := computeMonotonicLease(now, wall, issued, expires, keyExpires)
		// The documented ceilings are 24 h and a five-minute key-expiry margin.
		seconds := big.NewInt(86400)
		keyCutoff := new(big.Int).Sub(big.NewInt(keyExpires), big.NewInt(300))
		for _, cutoff := range []*big.Int{big.NewInt(expires), keyCutoff} {
			for _, start := range []int64{wall, issued} {
				remaining := new(big.Int).Sub(cutoff, big.NewInt(start))
				if remaining.Cmp(seconds) < 0 {
					seconds.Set(remaining)
				}
			}
		}
		valid := issued > 0 && expires > issued && keyExpires > 300 && seconds.Sign() > 0
		if !valid {
			if err == nil || ttl != 0 || !deadline.IsZero() {
				t.Fatal("invalid or expired lease returned authority")
			}
			return
		}
		want := time.Duration(seconds.Int64()) * time.Second
		if err != nil || ttl != want || !deadline.Equal(now.Add(want)) {
			t.Fatal("lease deadline differs from bounded arbitrary-precision oracle")
		}
		if wall < math.MaxInt64 {
			laterTTL, _, laterErr := computeMonotonicLease(now, wall+1, issued, expires, keyExpires)
			if laterErr == nil && laterTTL > ttl {
				t.Fatal("advancing wall time extended the lease")
			}
		}
	})
}
