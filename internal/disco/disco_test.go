package disco

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	testNetworkID  = "11111111-1111-4111-8111-111111111111"
	testSenderID   = "22222222-2222-4222-8222-222222222222"
	testReceiverID = "33333333-3333-4333-8333-333333333333"
	testOtherNetID = "44444444-4444-4444-8444-444444444444"
	testOtherID    = "55555555-5555-4555-8555-555555555555"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

func repeatByte32(v byte) [PublicKeyBytes]byte {
	var out [PublicKeyBytes]byte
	for i := range out {
		out[i] = v
	}
	return out
}

func syntheticSeed(start byte) []byte {
	seed := make([]byte, PublicKeyBytes)
	for i := range seed {
		seed[i] = start + byte(i)
	}
	return seed
}

func syntheticPair(t *testing.T) (Context, PairKeys, PairKeys, *ecdh.PrivateKey, *ecdh.PrivateKey) {
	t.Helper()
	aPriv, err := ecdh.X25519().NewPrivateKey(syntheticSeed(0x10))
	if err != nil {
		t.Fatalf("create synthetic A key: %v", err)
	}
	bPriv, err := ecdh.X25519().NewPrivateKey(syntheticSeed(0x50))
	if err != nil {
		t.Fatalf("create synthetic B key: %v", err)
	}
	var aPub, bPub [PublicKeyBytes]byte
	copy(aPub[:], aPriv.PublicKey().Bytes())
	copy(bPub[:], bPriv.PublicKey().Bytes())

	sharedAB, err := aPriv.ECDH(bPriv.PublicKey())
	if err != nil {
		t.Fatalf("ECDH A->B: %v", err)
	}
	sharedBA, err := bPriv.ECDH(aPriv.PublicKey())
	if err != nil {
		t.Fatalf("ECDH B->A: %v", err)
	}
	if !bytes.Equal(sharedAB, sharedBA) {
		t.Fatal("X25519 shared secrets disagree")
	}

	ctxAB := Context{
		NetworkID:           testNetworkID,
		SenderNodeID:        testSenderID,
		ReceiverNodeID:      testReceiverID,
		SenderDiscoPubKey:   aPub,
		ReceiverDiscoPubKey: bPub,
	}
	pairA, err := DerivePairKeys(sharedAB, ctxAB)
	if err != nil {
		t.Fatalf("DerivePairKeys A: %v", err)
	}
	pairB, err := DerivePairKeys(sharedBA, ctxAB.Reverse())
	if err != nil {
		t.Fatalf("DerivePairKeys B: %v", err)
	}
	return ctxAB, pairA, pairB, aPriv, bPriv
}

func TestDisco_DomainLengthsMatchSpec(t *testing.T) {
	// Verify actual ASCII lengths of section 12.2 domain strings without padding or truncation.
	if len(keySalt) != 27 {
		t.Fatalf("keySalt length = %d, want 27", len(keySalt))
	}
	if len(dirKeyInfoDomain) != 26 {
		t.Fatalf("dirKeyInfoDomain length = %d, want 26", len(dirKeyInfoDomain))
	}
	if InfoBytes != 204 {
		t.Fatalf("InfoBytes = %d, want 204", InfoBytes)
	}
	if AADBytes != 178 {
		t.Fatalf("AADBytes = %d, want 178", AADBytes)
	}
	if HeaderBytes != 38 {
		t.Fatalf("HeaderBytes = %d, want 38", HeaderBytes)
	}
	if WireBytes != 126 {
		t.Fatalf("WireBytes = %d, want 126", WireBytes)
	}
	if PlaintextBytes != 48 {
		t.Fatalf("PlaintextBytes = %d, want 48", PlaintextBytes)
	}
}

func TestDisco_GoldenVectors(t *testing.T) {
	// Section 12.3 synthetic public vectors.
	senderPub := repeatByte32(0x01)
	receiverPub := repeatByte32(0x02)
	nonce := [NonceBytes]byte(mustHex(t, "101112131415161718191a1b1c1d1e1f2021222324252627"))
	txID := TransactionID(mustHex(t, "a0a1a2a3a4a5a6a7a8a9aaab"))
	const bootEpoch uint64 = 0xb0b1b2b3b4b5b6b7

	wantHeader := mustHex(t, "5a484431"+"01"+"00"+strings.Repeat("01", 32))
	gotHeader, err := EncodeHeader(senderPub)
	if err != nil {
		t.Fatalf("EncodeHeader: %v", err)
	}
	if !bytes.Equal(gotHeader[:], wantHeader) {
		t.Fatalf("header mismatch:\ngot  %x\nwant %x", gotHeader[:], wantHeader)
	}

	wantPing := mustHex(t, "01"+"a0a1a2a3a4a5a6a7a8a9aaab"+"b0b1b2b3b4b5b6b7"+"0000000000000001"+strings.Repeat("00", 19))
	ping := Plaintext{
		Type:            MessagePing,
		TxID:            txID,
		SenderBootEpoch: bootEpoch,
		ProbeSeq:        1,
	}
	gotPing, err := EncodePlaintext(ping)
	if err != nil {
		t.Fatalf("EncodePlaintext(ping): %v", err)
	}
	if !bytes.Equal(gotPing[:], wantPing) {
		t.Fatalf("ping mismatch:\ngot  %x\nwant %x", gotPing[:], wantPing)
	}
	decPing, err := DecodePlaintext(gotPing[:])
	if err != nil || decPing != ping {
		t.Fatalf("DecodePlaintext(ping) = %+v, %v; want %+v, nil", decPing, err, ping)
	}

	wantPong := mustHex(t, "02"+"a0a1a2a3a4a5a6a7a8a9aaab"+"b0b1b2b3b4b5b6b7"+"0000000000000001"+"04"+"c633642a"+strings.Repeat("00", 12)+"a028")
	pong := Plaintext{
		Type:            MessagePong,
		TxID:            txID,
		SenderBootEpoch: bootEpoch,
		ProbeSeq:        1,
		Observed:        netip.MustParseAddrPort("198.51.100.42:41000"),
	}
	gotPong, err := EncodePlaintext(pong)
	if err != nil {
		t.Fatalf("EncodePlaintext(pong): %v", err)
	}
	if !bytes.Equal(gotPong[:], wantPong) {
		t.Fatalf("pong mismatch:\ngot  %x\nwant %x", gotPong[:], wantPong)
	}
	decPong, err := DecodePlaintext(gotPong[:])
	if err != nil || decPong != pong {
		t.Fatalf("DecodePlaintext(pong) = %+v, %v; want %+v, nil", decPong, err, pong)
	}

	// Independent section 12.2 info/AAD verification.
	ctx := Context{
		NetworkID:           testNetworkID,
		SenderNodeID:        testSenderID,
		ReceiverNodeID:      testReceiverID,
		SenderDiscoPubKey:   senderPub,
		ReceiverDiscoPubKey: receiverPub,
	}
	gotInfo, err := BuildInfo(ctx)
	if err != nil {
		t.Fatalf("BuildInfo: %v", err)
	}
	var wantInfo []byte
	wantInfo = append(wantInfo, "zedhub.disco.v1/dir-key/v1"...)
	wantInfo = binary.BigEndian.AppendUint16(wantInfo, 36)
	wantInfo = append(wantInfo, testNetworkID...)
	wantInfo = binary.BigEndian.AppendUint16(wantInfo, 36)
	wantInfo = append(wantInfo, testSenderID...)
	wantInfo = binary.BigEndian.AppendUint16(wantInfo, 36)
	wantInfo = append(wantInfo, testReceiverID...)
	wantInfo = append(wantInfo, senderPub[:]...)
	wantInfo = append(wantInfo, receiverPub[:]...)
	if !bytes.Equal(gotInfo[:], wantInfo) {
		t.Fatalf("info mismatch:\ngot  %x\nwant %x", gotInfo[:], wantInfo)
	}

	gotAAD, err := BuildAAD(gotHeader, ctx)
	if err != nil {
		t.Fatalf("BuildAAD: %v", err)
	}
	var wantAAD []byte
	wantAAD = append(wantAAD, wantHeader...)
	wantAAD = append(wantAAD, testNetworkID...)
	wantAAD = append(wantAAD, testSenderID...)
	wantAAD = append(wantAAD, testReceiverID...)
	wantAAD = append(wantAAD, receiverPub[:]...)
	if !bytes.Equal(gotAAD[:], wantAAD) {
		t.Fatalf("AAD mismatch:\ngot  %x\nwant %x", gotAAD[:], wantAAD)
	}

	// Full sealed vector from fixed synthetic X25519 seeds, cross-checked against
	// direct stdlib HKDF-SHA256 + XChaCha20-Poly1305.
	ctxAB, pairA, pairB, aPriv, bPriv := syntheticPair(t)
	defer pairA.Clear()
	defer pairB.Clear()

	wire, err := pairA.SealWithNonce(ping, nonce)
	if err != nil {
		t.Fatalf("SealWithNonce: %v", err)
	}
	if len(wire) != WireBytes || Classify(wire[:]) != KindV1 {
		t.Fatalf("unexpected sealed wire length or class: len=%d class=%v", len(wire), Classify(wire[:]))
	}

	shared, err := aPriv.ECDH(bPriv.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	refInfo, err := BuildInfo(ctxAB)
	if err != nil {
		t.Fatalf("BuildInfo(ctxAB): %v", err)
	}
	refKey, err := hkdf.Key(sha256.New, shared, []byte("zedhub.disco.v1/key-salt/v1"), string(refInfo[:]), 32)
	if err != nil {
		t.Fatalf("hkdf.Key: %v", err)
	}
	aead, err := chacha20poly1305.NewX(refKey)
	if err != nil {
		t.Fatalf("NewX: %v", err)
	}
	refHeader, err := EncodeHeader(ctxAB.SenderDiscoPubKey)
	if err != nil {
		t.Fatalf("EncodeHeader(ctxAB): %v", err)
	}
	refAAD, err := BuildAAD(refHeader, ctxAB)
	if err != nil {
		t.Fatalf("BuildAAD(ctxAB): %v", err)
	}
	var wantWire [WireBytes]byte
	copy(wantWire[:HeaderBytes], refHeader[:])
	copy(wantWire[HeaderBytes:HeaderBytes+NonceBytes], nonce[:])
	sealed := aead.Seal(nil, nonce[:], wantPing, refAAD[:])
	copy(wantWire[HeaderBytes+NonceBytes:], sealed)
	if wire != wantWire {
		t.Fatalf("sealed vector mismatch:\ngot  %x\nwant %x", wire, wantWire)
	}

	opened, err := pairB.Open(wire[:])
	if err != nil || opened != ping {
		t.Fatalf("pairB.Open = %+v, %v; want %+v, nil", opened, err, ping)
	}
}

func TestDisco_HeaderDisjointFromWGAndSTUN(t *testing.T) {
	// WireGuard messages: b[0] in 1..4, b[1..3] == 0x00.
	for _, msgType := range []byte{1, 2, 3, 4} {
		pkt := make([]byte, WireBytes)
		pkt[0] = msgType
		if got := Classify(pkt); got != KindNone {
			t.Fatalf("WireGuard type %d classified as %v, want KindNone", msgType, got)
		}
	}
	// STUN messages: top two bits of b[0] are 00, magic cookie at 4..8.
	for _, b0 := range []byte{0x00, 0x01, 0x3f} {
		pkt := make([]byte, WireBytes)
		pkt[0] = b0
		copy(pkt[4:8], []byte{0x21, 0x12, 0xa4, 0x42})
		if got := Classify(pkt); got != KindNone {
			t.Fatalf("STUN-shaped b[0]=0x%02x classified as %v, want KindNone", b0, got)
		}
	}
	// DTLS (20..63) and RTP (128..191).
	for _, b0 := range []byte{20, 63, 128, 191} {
		pkt := make([]byte, WireBytes)
		pkt[0] = b0
		if got := Classify(pkt); got != KindNone {
			t.Fatalf("b[0]=0x%02x classified as %v, want KindNone", b0, got)
		}
	}
	// Magic byte sanity (section 10.1).
	if Magic != [4]byte{0x5a, 0x48, 0x44, 0x31} {
		t.Fatalf("Magic = %x, want 5a484431", Magic)
	}
	if Magic[0]&0xc0 != 0x40 {
		t.Fatalf("Magic[0] top two bits = 0x%02x, want 0x40", Magic[0]&0xc0)
	}
	// Malformed ZHD1 packets must classify as KindMalformed so MuxBind strips them from WireGuard.
	valid := make([]byte, WireBytes)
	copy(valid[:4], Magic[:])
	valid[4] = Version
	valid[5] = Flags
	if Classify(valid) != KindV1 {
		t.Fatal("valid envelope not classified as KindV1")
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"magic only", []byte("ZHD1")},
		{"truncated 125", valid[:125]},
		{"oversized 127", append(append([]byte(nil), valid...), 0)},
		{"bad version 0", func() []byte { p := append([]byte(nil), valid...); p[4] = 0; return p }()},
		{"bad version 2", func() []byte { p := append([]byte(nil), valid...); p[4] = 2; return p }()},
		{"non-zero flags", func() []byte { p := append([]byte(nil), valid...); p[5] = 1; return p }()},
	} {
		if got := Classify(tc.pkt); got != KindMalformed {
			t.Fatalf("%s: Classify = %v, want KindMalformed", tc.name, got)
		}
	}
}

func TestDisco_DirectionalKeySeparationAndAAD(t *testing.T) {
	ctxAB, pairA, pairB, aPriv, bPriv := syntheticPair(t)
	defer pairA.Clear()
	defer pairB.Clear()

	shared, err := aPriv.ECDH(bPriv.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}

	ping := Plaintext{
		Type:            MessagePing,
		TxID:            TransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		SenderBootEpoch: 42,
		ProbeSeq:        7,
	}
	nonce := [NonceBytes]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24}
	wireAB, err := pairA.SealWithNonce(ping, nonce)
	if err != nil {
		t.Fatalf("SealWithNonce A->B: %v", err)
	}

	// Flipping every single byte of the 126-byte wire envelope (header, nonce, ciphertext, tag) must fail.
	for i := range wireAB {
		tampered := wireAB
		tampered[i] ^= 0x01
		if _, err := pairB.Open(tampered[:]); err == nil {
			t.Fatalf("flipping wire byte %d succeeded", i)
		}
	}

	// Flipping every byte of reconstructed AAD context (network_id, sender_node_id,
	// receiver_node_id, receiver_disco_pubkey) must fail authentication.
	for _, tc := range []struct {
		name   string
		mutate func(Context) Context
	}{
		{"wrong network", func(c Context) Context { c.NetworkID = testOtherNetID; return c }},
		{"wrong sender node", func(c Context) Context { c.SenderNodeID = testOtherID; return c }},
		{"wrong receiver node", func(c Context) Context { c.ReceiverNodeID = testOtherID; return c }},
		{"wrong receiver pubkey", func(c Context) Context { c.ReceiverDiscoPubKey[0] ^= 0x01; return c }},
	} {
		wrongCtx := tc.mutate(ctxAB)
		// Test both with freshly derived key for wrongCtx AND reusing the original key with wrongCtx AAD.
		if _, err := Open(pairB.Recv(), wrongCtx, wireAB[:]); err == nil {
			t.Fatalf("%s (original key, wrong AAD): Open succeeded", tc.name)
		}
		wrongKey, err := DeriveKey(shared, wrongCtx)
		if err != nil {
			t.Fatalf("%s: DeriveKey: %v", tc.name, err)
		}
		if _, err := Open(wrongKey, wrongCtx, wireAB[:]); err == nil {
			wrongKey.Clear()
			t.Fatalf("%s (wrong derived key): Open succeeded", tc.name)
		}
		wrongKey.Clear()
	}

	// Reflection: A->B packet replayed back to A (as B->A) must fail.
	if _, err := pairA.Open(wireAB[:]); err == nil {
		t.Fatal("reflected A->B packet opened by A as B->A")
	}
	// Also test swapping key direction directly with the same wire bytes.
	if _, err := Open(pairA.Send(), ctxAB.Reverse(), wireAB[:]); err == nil {
		t.Fatal("reflected packet opened with reverse context")
	}

	// Ping and Pong with identical tx_id/boot_epoch/probe_seq differ only by authenticated msg_type.
	pong := ping
	pong.Type = MessagePong
	wirePong, err := pairA.SealWithNonce(pong, nonce)
	if err != nil {
		t.Fatalf("SealWithNonce(pong): %v", err)
	}
	// Verify ciphertext byte 0 differs (same key, same nonce, same AAD -> stream cipher XOR flips bit).
	if wireAB[HeaderBytes+NonceBytes] == wirePong[HeaderBytes+NonceBytes] {
		t.Fatal("Ping and Pong ciphertext byte 0 unexpectedly equal")
	}
	// Verify tag differs and flipping ciphertext byte 0 of Ping fails auth instead of turning into Pong.
	if bytes.Equal(wireAB[WireBytes-TagBytes:], wirePong[WireBytes-TagBytes:]) {
		t.Fatal("Ping and Pong tags unexpectedly equal")
	}
	forgedPong := wireAB
	forgedPong[HeaderBytes+NonceBytes] ^= byte(MessagePing ^ MessagePong)
	if _, err := pairB.Open(forgedPong[:]); err == nil {
		t.Fatal("mutating Ping msg_type bit into Pong passed authentication")
	}
}

func TestDisco_PlaintextValidation(t *testing.T) {
	validPing := Plaintext{
		Type:            MessagePing,
		TxID:            TransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	}
	rawPing, err := EncodePlaintext(validPing)
	if err != nil {
		t.Fatalf("EncodePlaintext(ping): %v", err)
	}
	// Non-zero reserved pad bytes on Ping must be rejected.
	for i := 29; i < PlaintextBytes; i++ {
		bad := rawPing
		bad[i] = 1
		if _, err := DecodePlaintext(bad[:]); err == nil {
			t.Fatalf("Ping with non-zero pad byte %d accepted", i)
		}
	}
	// Zero probe_seq rejected.
	badSeq := rawPing
	for i := 21; i < 29; i++ {
		badSeq[i] = 0
	}
	if _, err := DecodePlaintext(badSeq[:]); err == nil {
		t.Fatal("Ping with probe_seq=0 accepted")
	}
	// Invalid msg_type rejected.
	for _, typ := range []byte{0x00, 0x03, 0xff} {
		bad := rawPing
		bad[0] = typ
		if _, err := DecodePlaintext(bad[:]); err == nil {
			t.Fatalf("msg_type=0x%02x accepted", typ)
		}
	}
	// Wrong length rejected.
	if _, err := DecodePlaintext(rawPing[:PlaintextBytes-1]); err == nil {
		t.Fatal("truncated plaintext accepted")
	}
	if _, err := DecodePlaintext(append(rawPing[:], 0)); err == nil {
		t.Fatal("oversized plaintext accepted")
	}
	// Ping with observed address refused on encode.
	badPingEnc := validPing
	badPingEnc.Observed = netip.MustParseAddrPort("198.51.100.1:1234")
	if _, err := EncodePlaintext(badPingEnc); err == nil {
		t.Fatal("EncodePlaintext accepted Ping with Observed set")
	}

	// Valid Pong with omitted observed address.
	pongOmitted := Plaintext{
		Type:            MessagePong,
		TxID:            validPing.TxID,
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	}
	rawPongOmitted, err := EncodePlaintext(pongOmitted)
	if err != nil {
		t.Fatalf("EncodePlaintext(pong omitted): %v", err)
	}
	if dec, err := DecodePlaintext(rawPongOmitted[:]); err != nil || dec.Observed.IsValid() {
		t.Fatalf("omitted Pong decode = %+v, %v", dec, err)
	}
	// Omitted family with non-zero addr or port rejected.
	for i := 30; i < PlaintextBytes; i++ {
		bad := rawPongOmitted
		bad[i] = 1
		if _, err := DecodePlaintext(bad[:]); err == nil {
			t.Fatalf("omitted Pong with non-zero byte %d accepted", i)
		}
	}

	// Valid Pong with IPv6.
	pongV6 := pongOmitted
	pongV6.Observed = netip.MustParseAddrPort("[2001:db8::42]:41000")
	rawV6, err := EncodePlaintext(pongV6)
	if err != nil {
		t.Fatalf("EncodePlaintext(pong v6): %v", err)
	}
	if dec, err := DecodePlaintext(rawV6[:]); err != nil || dec != pongV6 {
		t.Fatalf("IPv6 Pong decode = %+v, %v; want %+v", dec, err, pongV6)
	}

	// Invalid observed families and addresses rejected.
	for _, fam := range []byte{0x01, 0x05, 0xff} {
		bad := rawPongOmitted
		bad[29] = fam
		if _, err := DecodePlaintext(bad[:]); err == nil {
			t.Fatalf("Pong with observed_family=0x%02x accepted", fam)
		}
	}
	// IPv4 trailing bytes non-zero.
	badV4Pad := rawPongOmitted
	badV4Pad[29] = 0x04
	copy(badV4Pad[30:34], []byte{198, 51, 100, 42})
	badV4Pad[34] = 1
	binary.BigEndian.PutUint16(badV4Pad[46:48], 41000)
	if _, err := DecodePlaintext(badV4Pad[:]); err == nil {
		t.Fatal("IPv4 Pong with non-zero padding accepted")
	}
	for _, apStr := range []string{
		"198.51.100.42:0",
		"0.0.0.0:41000",
		"224.0.0.1:41000",
		"255.255.255.255:41000",
		"[::]:41000",
		"[ff02::1]:41000",
		"[::ffff:198.51.100.42]:41000",
		"[fe80::1%eth0]:41000",
		"[2001:db8::1]:0",
	} {
		bad := pongOmitted
		bad.Observed = netip.MustParseAddrPort(apStr)
		if _, err := EncodePlaintext(bad); err == nil {
			t.Fatalf("EncodePlaintext accepted invalid observed address %s", apStr)
		}
	}
	// Also decode raw mapped v4-in-v6 and unspecified/multicast/port-0 IPv6 directly.
	rawMapped := rawPongOmitted
	rawMapped[29] = 0x06
	rawMapped[40], rawMapped[41] = 0xff, 0xff
	copy(rawMapped[42:46], []byte{198, 51, 100, 42})
	binary.BigEndian.PutUint16(rawMapped[46:48], 41000)
	if _, err := DecodePlaintext(rawMapped[:]); err == nil {
		t.Fatal("DecodePlaintext accepted IPv4-mapped IPv6 observed address")
	}
}

func TestDisco_RejectZeroAndLowOrderKeys(t *testing.T) {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	bigToLE32 := func(x *big.Int) [32]byte {
		var out [32]byte
		b := x.Bytes()
		for i := range b {
			out[len(b)-1-i] = b[i]
		}
		return out
	}

	// RFC 7748 / SafeCurves low-order u-coordinates mod p.
	canonicalLow := [][32]byte{
		bigToLE32(big.NewInt(0)),
		bigToLE32(big.NewInt(1)),
		[32]byte(mustHex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")),
		[32]byte(mustHex(t, "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")),
		bigToLE32(new(big.Int).Sub(p, big.NewInt(1))),
	}

	// Reference check with crypto/ecdh and a random private key: every listed point
	// must fail ECDH (all-zero shared secret), and every encoding (canonical, +p,
	// high-bit set) must be rejected by ValidatePublicKey.
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var allBad [][32]byte
	for _, pt := range canonicalLow {
		allBad = append(allBad, pt)
		withHigh := pt
		withHigh[31] |= 0x80
		allBad = append(allBad, withHigh)

		u := new(big.Int)
		var be [32]byte
		for i := range pt {
			be[31-i] = pt[i]
		}
		u.SetBytes(be[:])
		uPlusP := new(big.Int).Add(u, p)
		if uPlusP.BitLen() <= 255 {
			nonCanon := bigToLE32(uPlusP)
			allBad = append(allBad, nonCanon)
			nonCanonHigh := nonCanon
			nonCanonHigh[31] |= 0x80
			allBad = append(allBad, nonCanonHigh)
		}
	}
	for i, bad := range allBad {
		pub, err := ecdh.X25519().NewPublicKey(bad[:])
		if err != nil {
			t.Fatalf("bad[%d]: NewPublicKey: %v", i, err)
		}
		if _, err := priv.ECDH(pub); err == nil {
			t.Fatalf("bad[%d] (%x): reference ECDH did not reject low-order point", i, bad)
		}
		if err := ValidatePublicKey(bad[:]); err == nil {
			t.Fatalf("bad[%d] (%x): ValidatePublicKey accepted low-order point", i, bad)
		}
	}

	// Non-canonical encodings of the normal basepoint u=9 must also be refused (OD-P202-7).
	basePlusP := bigToLE32(new(big.Int).Add(p, big.NewInt(9)))
	if err := ValidatePublicKey(basePlusP[:]); err == nil {
		t.Fatalf("non-canonical p+9 accepted")
	}
	baseHigh := bigToLE32(big.NewInt(9))
	baseHigh[31] |= 0x80
	if err := ValidatePublicKey(baseHigh[:]); err == nil {
		t.Fatalf("basepoint with high bit set accepted")
	}
	// Canonical basepoint u=9 and random public keys must be accepted.
	base9 := bigToLE32(big.NewInt(9))
	if err := ValidatePublicKey(base9[:]); err != nil {
		t.Fatalf("canonical basepoint u=9 rejected: %v", err)
	}
	if err := ValidatePublicKey(priv.PublicKey().Bytes()); err != nil {
		t.Fatalf("random valid X25519 public key rejected: %v", err)
	}
	// Wrong lengths rejected.
	for _, n := range []int{0, 1, 31, 33, 64} {
		if err := ValidatePublicKey(make([]byte, n)); err == nil {
			t.Fatalf("length %d accepted", n)
		}
	}
	// All-zero shared secret refused by DeriveKey.
	ctx := Context{
		NetworkID:           testNetworkID,
		SenderNodeID:        testSenderID,
		ReceiverNodeID:      testReceiverID,
		SenderDiscoPubKey:   repeatByte32(0x01),
		ReceiverDiscoPubKey: repeatByte32(0x02),
	}
	if _, err := DeriveKey(make([]byte, 32), ctx); err == nil {
		t.Fatal("DeriveKey accepted all-zero shared secret")
	}
}

func TestDisco_ReplayCache30sAndFullNoEvict(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cache := NewReplayCache(func() time.Time { return now })
	pubA := repeatByte32(0x01)
	pubB := repeatByte32(0x02)

	makeTx := func(i int) TransactionID {
		var tx TransactionID
		binary.BigEndian.PutUint64(tx[4:], uint64(i))
		return tx
	}

	tx0 := makeTx(0)
	if res := cache.Record(testSenderID, pubA, tx0); res != ReplayAccepted {
		t.Fatalf("first Record = %v, want ReplayAccepted", res)
	}
	// Duplicate immediately.
	if res := cache.Record(testSenderID, pubA, tx0); res != ReplayDuplicate {
		t.Fatalf("immediate duplicate = %v, want ReplayDuplicate", res)
	}
	// At 30 s - 1 ns: still live.
	now = now.Add(ReplayWindow - time.Nanosecond)
	if res := cache.Record(testSenderID, pubA, tx0); res != ReplayDuplicate {
		t.Fatalf("at 30s-1ns = %v, want ReplayDuplicate", res)
	}
	// At exactly 30 s: conservative refuse (live on inclusive boundary).
	now = now.Add(time.Nanosecond)
	if res := cache.Record(testSenderID, pubA, tx0); res != ReplayDuplicate {
		t.Fatalf("at exactly 30s = %v, want ReplayDuplicate", res)
	}
	// At 30 s + 1 ns: expired and accepted again.
	now = now.Add(time.Nanosecond)
	if res := cache.Record(testSenderID, pubA, tx0); res != ReplayAccepted {
		t.Fatalf("at 30s+1ns = %v, want ReplayAccepted", res)
	}

	// Fill peer A's 320-entry share with live entries (tx0 is already in it).
	for i := 1; i < MaxReplayEntriesPerPeer; i++ {
		if res := cache.Record(testSenderID, pubA, makeTx(i)); res != ReplayAccepted {
			t.Fatalf("fill entry %d = %v, want ReplayAccepted", i, res)
		}
	}
	// 321st distinct entry MUST be refused without evicting live entries.
	if res := cache.Record(testSenderID, pubA, makeTx(999)); res != ReplayPeerFull {
		t.Fatalf("overflow entry = %v, want ReplayPeerFull", res)
	}
	// Verify tx0 was NOT evicted.
	if !cache.Seen(testSenderID, pubA, tx0) {
		t.Fatal("live entry tx0 was evicted when peer share filled")
	}
	// One peer cannot block another peer.
	if res := cache.Record(testReceiverID, pubB, tx0); res != ReplayAccepted {
		t.Fatalf("second peer blocked by full first peer: %v", res)
	}

	// After > 30 s, peer A's share accepts new entries again.
	now = now.Add(ReplayWindow + time.Nanosecond)
	if res := cache.Record(testSenderID, pubA, makeTx(999)); res != ReplayAccepted {
		t.Fatalf("after expiry Record = %v, want ReplayAccepted", res)
	}

	// Bounded number of peers (49).
	cache2 := NewReplayCache(func() time.Time { return now })
	for i := range MaxReplayPeers {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		if res := cache2.Record(id, pubA, tx0); res != ReplayAccepted {
			t.Fatalf("peer %d Record = %v, want ReplayAccepted", i, res)
		}
	}
	extraID := "00000000-0000-4000-8000-000000000099"
	if res := cache2.Record(extraID, pubA, tx0); res != ReplayPeersFull {
		t.Fatalf("50th peer = %v, want ReplayPeersFull", res)
	}
	// Removing one peer makes room for the new peer.
	cache2.RemovePeer("00000000-0000-4000-8000-000000000000")
	if res := cache2.Record(extraID, pubA, tx0); res != ReplayAccepted {
		t.Fatalf("after RemovePeer, Record = %v, want ReplayAccepted", res)
	}
	// Peer removal clears its seen tx IDs.
	cache2.RemovePeer(extraID)
	if cache2.Seen(extraID, pubA, tx0) {
		t.Fatal("removed peer entry still visible")
	}

	// Backward wall-clock jump must not break expiry or panic.
	now = now.Add(-time.Hour)
	if res := cache2.Record(extraID, pubA, tx0); res != ReplayAccepted {
		t.Fatalf("after backward clock jump = %v, want ReplayAccepted", res)
	}
}

func TestDisco_RateLimitsAndAmplification1x(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rl := NewRateLimiter(func() time.Time { return now })

	// Per-source IPv4 /32 burst = 40.
	srcV4 := netip.MustParseAddr("198.51.100.10")
	for i := range int(PerSourceBurst) {
		if got := rl.AllowSource(srcV4); got != AllowOK {
			t.Fatalf("v4 burst %d = %v, want AllowOK", i, got)
		}
	}
	if got := rl.AllowSource(srcV4); got != AllowSourceLimited {
		t.Fatalf("v4 burst+1 = %v, want AllowSourceLimited", got)
	}
	// IPv4-mapped IPv6 shares the same /32 bucket.
	if got := rl.AllowSource(netip.MustParseAddr("::ffff:198.51.100.10")); got != AllowSourceLimited {
		t.Fatalf("v4-in-v6 bypassed /32 bucket: %v", got)
	}
	// Refill after 1 s allows 20 more.
	now = now.Add(time.Second)
	for i := range int(PerSourceRatePerSec) {
		if got := rl.AllowSource(srcV4); got != AllowOK {
			t.Fatalf("v4 refill %d = %v, want AllowOK", i, got)
		}
	}
	if got := rl.AllowSource(srcV4); got != AllowSourceLimited {
		t.Fatalf("v4 refill+1 = %v, want AllowSourceLimited", got)
	}

	// IPv6 /64 prefix grouping prevents interface-ID rotation bypass.
	for i := range int(PerSourceBurst) {
		addr := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1))
		if got := rl.AllowSource(addr); got != AllowOK {
			t.Fatalf("v6 /64 burst %d = %v, want AllowOK", i, got)
		}
	}
	if got := rl.AllowSource(netip.MustParseAddr("2001:db8:1:2::ffff")); got != AllowSourceLimited {
		t.Fatalf("v6 /64 rotation bypassed bucket: %v", got)
	}

	// Address flood cannot grow the table beyond MaxSourceEntries (4096).
	rlFlood := NewRateLimiter(func() time.Time { return now })
	for i := range MaxSourceEntries + 500 {
		var b [4]byte
		b[0] = 10
		b[1] = byte(i >> 16)
		b[2] = byte(i >> 8)
		b[3] = byte(i)
		rlFlood.AllowSource(netip.AddrFrom4(b))
	}
	if rlFlood.SourceLen() != MaxSourceEntries {
		t.Fatalf("SourceLen = %d, want %d", rlFlood.SourceLen(), MaxSourceEntries)
	}
	if rlFlood.Evictions() != 500 {
		t.Fatalf("Evictions = %d, want 500", rlFlood.Evictions())
	}

	// Global budget (burst 1000) across many distinct sources.
	now = now.Add(time.Minute)
	rlGlobal := NewRateLimiter(func() time.Time { return now })
	allowed := 0
	for i := range int(GlobalBurst) + 200 {
		var b [4]byte
		b[0] = 192
		b[1] = 0
		b[2] = byte(i >> 8)
		b[3] = byte(i)
		if rlGlobal.AllowSource(netip.AddrFrom4(b)) == AllowOK {
			allowed++
		}
	}
	if allowed != int(GlobalBurst) {
		t.Fatalf("global allowed = %d, want %d", allowed, int(GlobalBurst))
	}

	// Per-peer Ping and Pong buckets (burst 20, rate 10/s, bounded 49 peers).
	for i := range int(PerPeerBurst) {
		if !rl.AllowPeerPing(testSenderID) {
			t.Fatalf("peer ping burst %d refused", i)
		}
		if !rl.AllowPeerPong(testSenderID) {
			t.Fatalf("peer pong burst %d refused", i)
		}
	}
	if rl.AllowPeerPing(testSenderID) {
		t.Fatal("peer ping burst+1 allowed")
	}
	if rl.AllowPeerPong(testSenderID) {
		t.Fatal("peer pong burst+1 allowed")
	}
	// One peer cannot exhaust another peer's bucket.
	if !rl.AllowPeerPing(testReceiverID) {
		t.Fatal("second peer ping blocked by first peer")
	}
	// Bounded peer map.
	rlPeers := NewRateLimiter(func() time.Time { return now })
	for i := range MaxRateLimitPeers {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		if !rlPeers.AllowPeerPing(id) {
			t.Fatalf("peer %d ping refused", i)
		}
	}
	if rlPeers.AllowPeerPing("00000000-0000-4000-8000-000000000099") {
		t.Fatal("50th peer allowed past MaxRateLimitPeers")
	}
	rlPeers.RemovePeer("00000000-0000-4000-8000-000000000000")
	if !rlPeers.AllowPeerPing("00000000-0000-4000-8000-000000000099") {
		t.Fatal("new peer refused after RemovePeer")
	}

	// Wire size amplification is strictly 1.00x (Ping == Pong == 126 bytes).
	if WireBytes != 126 {
		t.Fatalf("WireBytes = %d, want 126", WireBytes)
	}
}

func TestDisco_RedactionAndClear(t *testing.T) {
	ctxAB, pairA, pairB, _, _ := syntheticPair(t)
	defer pairB.Clear()

	key := pairA.Send()
	rawSend := append([]byte(nil), (*key.material).raw[:]...)
	rawRecv := append([]byte(nil), (*pairA.Recv().material).raw[:]...)
	assertNoKeyBytes := func(output string) {
		t.Helper()
		for _, secret := range [][]byte{rawSend, rawRecv} {
			for _, encoded := range []string{
				string(secret),
				hex.EncodeToString(secret),
				base64.StdEncoding.EncodeToString(secret),
				base64.RawStdEncoding.EncodeToString(secret),
				fmt.Sprintf("%d", secret),
			} {
				if strings.Contains(output, encoded) {
					t.Fatal("diagnostic output exposed derived disco key bytes")
				}
			}
		}
	}

	// Direct values, pointers, and exported struct fields must redact to [REDACTED].
	for _, value := range []any{key, &key, pairA, &pairA, struct{ K Key }{key}, struct{ P PairKeys }{pairA}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
			output := fmt.Sprintf(format, value)
			if !strings.Contains(output, "[REDACTED]") {
				t.Fatalf("format %s on %T was not redacted: %q", format, value, output)
			}
			assertNoKeyBytes(output)
		}
		if b, err := json.Marshal(value); err != nil || !bytes.Contains(b, []byte("[REDACTED]")) {
			t.Fatalf("json.Marshal(%T) = %q, %v; want [REDACTED]", value, b, err)
		}
	}
	// AB-21: fmt ignores methods on unexported struct fields, so double-pointer
	// indirection ensures raw derived key bytes still never appear.
	for _, value := range []any{struct{ k Key }{key}, struct{ p PairKeys }{pairA}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
			assertNoKeyBytes(fmt.Sprintf(format, value))
		}
	}
	if text, err := key.MarshalText(); err != nil || string(text) != "[REDACTED]" {
		t.Fatalf("Key.MarshalText = %q, %v; want [REDACTED]", text, err)
	}
	if text, err := pairA.MarshalText(); err != nil || string(text) != "[REDACTED]" {
		t.Fatalf("PairKeys.MarshalText = %q, %v; want [REDACTED]", text, err)
	}
	if lv := key.LogValue().Resolve(); lv.Kind() != slog.KindString || lv.String() != "[REDACTED]" {
		t.Fatalf("Key.LogValue = %v, want [REDACTED]", lv)
	}
	if lv := pairA.LogValue().Resolve(); lv.Kind() != slog.KindString || lv.String() != "[REDACTED]" {
		t.Fatalf("PairKeys.LogValue = %v, want [REDACTED]", lv)
	}
	if _, err := pairA.Seal(Plaintext{Type: MessagePing, ProbeSeq: 1}); err != nil {
		t.Fatalf("Seal before Clear failed: %v", err)
	}

	pairA.Clear()
	if pairA.Send().IsValid() || pairA.Recv().IsValid() {
		t.Fatal("PairKeys still valid after Clear")
	}
	if !bytes.Equal((*key.material).raw[:], make([]byte, 32)) {
		t.Fatal("key backing storage was not zeroed by Clear")
	}
	if _, err := pairA.Seal(Plaintext{Type: MessagePing, ProbeSeq: 1}); err == nil {
		t.Fatal("Seal succeeded after Clear")
	}
	if _, err := Open(key, ctxAB, make([]byte, WireBytes)); err == nil {
		t.Fatal("Open succeeded with cleared Key copy")
	}
}

func TestDisco_ConcurrentUse(t *testing.T) {
	_, pairA, pairB, _, _ := syntheticPair(t)
	defer pairA.Clear()
	defer pairB.Clear()

	cache := NewReplayCache(nil)
	rl := NewRateLimiter(nil)

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 25 {
				var tx TransactionID
				binary.BigEndian.PutUint64(tx[4:], uint64(id*100+i+1))
				p := Plaintext{
					Type:            MessagePing,
					TxID:            tx,
					SenderBootEpoch: 1,
					ProbeSeq:        uint64(i + 1),
				}
				wire, err := pairA.Seal(p)
				if err != nil {
					t.Errorf("Seal: %v", err)
					return
				}
				got, err := pairB.Open(wire[:])
				if err != nil || got != p {
					t.Errorf("Open: %+v, %v", got, err)
					return
				}
				_ = cache.Record(testSenderID, pairA.sendCtx.SenderDiscoPubKey, tx)
				_ = rl.AllowSource(netip.MustParseAddr("198.51.100.1"))
				_ = rl.AllowPeerPing(testSenderID)
				_ = rl.AllowPeerPong(testSenderID)
			}
		}(g)
	}
	wg.Wait()
}

func TestAB04_EnvelopeExactSize(t *testing.T) {
	_, pairA, pairB, _, _ := syntheticPair(t)
	defer pairA.Clear()
	defer pairB.Clear()
	wire, err := pairA.SealWithNonce(Plaintext{
		Type:            MessagePing,
		TxID:            TransactionID{1},
		SenderBootEpoch: 42,
		ProbeSeq:        1,
	}, [NonceBytes]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEnvelope(wire[:]); err != nil {
		t.Fatalf("%d bytes: %v", WireBytes, err)
	}
	for _, raw := range [][]byte{wire[:WireBytes-1], append(bytes.Clone(wire[:]), 0)} {
		if got, err := DecodeEnvelope(raw); !errors.Is(err, ErrMalformed) || got != (Envelope{}) {
			t.Errorf("%d bytes: err = %v, want ErrMalformed", len(raw), err)
		}
	}
}
