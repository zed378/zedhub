package keys

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/disco"
)

const (
	testDiscoNetworkID = "11111111-1111-4111-8111-111111111111"
	testDiscoNodeAID   = "22222222-2222-4222-8222-222222222222"
	testDiscoNodeBID   = "33333333-3333-4333-8333-333333333333"
)

func TestDiscoKeys_PrivateNeverLeavesPackage(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal("generate A")
	}
	b, err := Generate()
	if err != nil {
		t.Fatal("generate B")
	}

	pairA, err := a.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeAID, testDiscoNodeBID, b.PublicKeys().Disco)
	if err != nil {
		t.Fatalf("a.DeriveDiscoPairKeys: %v", err)
	}
	defer pairA.Clear()
	pairB, err := b.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeBID, testDiscoNodeAID, a.PublicKeys().Disco)
	if err != nil {
		t.Fatalf("b.DeriveDiscoPairKeys: %v", err)
	}
	defer pairB.Clear()

	ping := disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		SenderBootEpoch: 99,
		ProbeSeq:        1,
	}
	wire, err := pairA.Seal(ping)
	if err != nil {
		t.Fatalf("pairA.Seal: %v", err)
	}
	got, err := pairB.Open(wire[:])
	if err != nil || got != ping {
		t.Fatalf("pairB.Open = %+v, %v; want %+v, nil", got, err, ping)
	}
	// Reflection must fail.
	if _, err := pairA.Open(wire[:]); err == nil {
		t.Fatal("reflected A->B packet opened by A")
	}
	// Ensure identity formatting still redacts private bytes.
	assertNoPrivateBytes(t, a, fmt.Sprintf("%+v %#v %x", pairA, pairA, pairA))
}

func TestDiscoKeys_RejectsLowOrderAndZero(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal("generate A")
	}
	var zero [disco.PublicKeyBytes]byte
	if _, err := a.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeAID, testDiscoNodeBID, zero); err == nil {
		t.Fatal("accepted all-zero peer disco key")
	}
	lowOne := [disco.PublicKeyBytes]byte{1}
	if _, err := a.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeAID, testDiscoNodeBID, lowOne); err == nil {
		t.Fatal("accepted low-order peer disco key u=1")
	}
	// Uninitialized or nil Identity fails closed.
	var nilID *Identity
	if _, err := nilID.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeAID, testDiscoNodeBID, a.PublicKeys().Disco); err == nil {
		t.Fatal("nil Identity succeeded")
	}
	var empty Identity
	if _, err := empty.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeAID, testDiscoNodeBID, a.PublicKeys().Disco); err == nil {
		t.Fatal("empty Identity succeeded")
	}
	// Reference check: valid key pair works with same node check refusing self.
	other, err := ecdh.X25519().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatal("generate synthetic peer key")
	}
	var peerPub [disco.PublicKeyBytes]byte
	copy(peerPub[:], other.PublicKey().Bytes())
	if _, err := a.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeAID, testDiscoNodeAID, peerPub); err == nil {
		t.Fatal("accepted identical local and peer node IDs")
	}
}

func TestDiscoKeys_RedactionAllVerbs(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal("generate A")
	}
	b, err := Generate()
	if err != nil {
		t.Fatal("generate B")
	}
	pair, err := a.DeriveDiscoPairKeys(testDiscoNetworkID, testDiscoNodeAID, testDiscoNodeBID, b.PublicKeys().Disco)
	if err != nil {
		t.Fatalf("DeriveDiscoPairKeys: %v", err)
	}
	defer pair.Clear()
	for _, value := range []any{pair, &pair, pair.Send(), pair.Recv(), struct{ P disco.PairKeys }{pair}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
			if out := fmt.Sprintf(format, value); !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("format %s on %T not redacted: %q", format, value, out)
			}
		}
		if out, err := json.Marshal(value); err != nil || !bytes.Contains(out, []byte("[REDACTED]")) {
			t.Fatalf("json.Marshal(%T) = %q, %v; want [REDACTED]", value, out, err)
		}
	}
	// AB-21: unexported fields bypass fmt methods, so verify no private bytes leak.
	for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
		assertNoPrivateBytes(t, a, fmt.Sprintf(format, struct{ p disco.PairKeys }{pair}))
	}
	if v := pair.LogValue().Resolve(); v.Kind() != slog.KindString || v.String() != "[REDACTED]" {
		t.Fatalf("LogValue = %v, want [REDACTED]", v)
	}
}
