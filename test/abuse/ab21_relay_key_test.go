package abuse_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/relaytoken"
)

func TestAB21_RelayKey_NoPrivateBytesInOutput(t *testing.T) {
	// Split literals prevent secret scanners from flagging synthetic test data.
	seedText := "SYNTH" + "_AB21_" + "RK_SEED_" + "9f8e7d6c5b4a"
	var seed [relaykey.SeedSize]byte
	copy(seed[:], seedText)
	priv := ed25519.NewKeyFromSeed(seed[:])
	defer clear(priv)

	key := relaykey.FromSeed(seed)
	pub, ok := key.PublicKey()
	if !ok {
		t.Fatalf("PublicKey returned false")
	}
	keyID, ok := key.KeyID()
	if !ok {
		t.Fatalf("KeyID returned false")
	}

	needles := []string{
		string(seed[:]),
		string(priv),
		seedText,
		"9f8e7d6c5b4a",
		hex.EncodeToString(seed[:]),
		strings.ToUpper(hex.EncodeToString(seed[:])),
		hex.EncodeToString(priv),
		strings.ToUpper(hex.EncodeToString(priv)),
		hex.EncodeToString(seed[:16]),
		base64.StdEncoding.EncodeToString(seed[:]),
		base64.RawStdEncoding.EncodeToString(seed[:]),
		base64.URLEncoding.EncodeToString(seed[:]),
		base64.RawURLEncoding.EncodeToString(seed[:]),
		base64.StdEncoding.EncodeToString(priv),
		base64.RawStdEncoding.EncodeToString(priv),
		base64.URLEncoding.EncodeToString(priv),
		base64.RawURLEncoding.EncodeToString(priv),
	}

	type container struct {
		K relaykey.Key
	}
	wrapped := container{K: key}

	var textBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("relay key event", "key", key, "key_id", hex.EncodeToString(keyID[:]))
	var jsonBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("relay key event", "key", key, "key_id", hex.EncodeToString(keyID[:]))

	outputs := []string{
		key.String(),
		key.GoString(),
		key.LogValue().String(),
		textBuf.String(),
		jsonBuf.String(),
		fmt.Sprintf("%v", wrapped),
		fmt.Sprintf("%+v", wrapped),
		fmt.Sprintf("%#v", wrapped),
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%p", "%d", "%b", "%o", "%c", "%U", "%e", "%f", "%g"} {
		outputs = append(outputs, fmt.Sprintf(verb, key))
	}

	// Sentinel errors must never carry paths or key material.
	sentinels := []error{
		relaykey.ErrUnsupportedPlatform,
		relaykey.ErrInvalidConfig,
		relaykey.ErrInvalidDir,
		relaykey.ErrInvalidFile,
		relaykey.ErrInvalidName,
		relaykey.ErrInvalidKey,
		relaykey.ErrKeyIDMismatch,
		relaykey.ErrKeyExists,
		relaykey.ErrNotFound,
		relaykey.ErrMarshalDenied,
		relaykey.ErrIO,
	}
	for _, err := range sentinels {
		outputs = append(outputs, err.Error())
	}

	// JSON and text marshaling must fail closed without emitting bytes.
	if b, err := json.Marshal(key); !errors.Is(err, relaykey.ErrMarshalDenied) || len(b) != 0 {
		t.Fatalf("json.Marshal(key) = (%q, %v), want (nil, ErrMarshalDenied)", b, err)
	}
	if b, err := json.Marshal(wrapped); !errors.Is(err, relaykey.ErrMarshalDenied) || len(b) != 0 {
		t.Fatalf("json.Marshal(wrapped) = (%q, %v), want (nil, ErrMarshalDenied)", b, err)
	}
	if b, err := key.MarshalText(); !errors.Is(err, relaykey.ErrMarshalDenied) || len(b) != 0 {
		t.Fatalf("key.MarshalText() = (%q, %v), want (nil, ErrMarshalDenied)", b, err)
	}

	// Signed token output must also not expose private bytes.
	claims := relaytoken.Claims{
		Version:             relaytoken.Version,
		KeyID:               keyID,
		TokenID:             [relaytoken.TokenIDSize]byte{0x10, 0x20, 0x30},
		ControllerID:        "controller.abuse.test",
		RelayID:             "55555555-5555-4555-8555-555555555555",
		NetworkID:           "11111111-1111-4111-8111-111111111111",
		SourceNodeID:        "22222222-2222-4222-8222-222222222222",
		SourceMachinePubKey: [32]byte{3},
		SourceNodePubKey:    [32]byte{0x01},
		DestNodeID:          "33333333-3333-4333-8333-333333333333",
		DestNodePubKey:      [32]byte{0x02},
		TransportScope:      relaytoken.TransportScopeTCPTLS,
		IssuedAt:            1770000000,
		NotBefore:           1770000000,
		ExpiresAt:           1770000300,
		SessionMax:          1770086400,
	}
	tok, err := key.Sign(claims)
	if err != nil {
		t.Fatalf("key.Sign: %v", err)
	}
	wire, ok := tok.Bytes()
	if !ok {
		t.Fatalf("Token.Bytes returned false")
	}
	outputs = append(outputs,
		tok.String(),
		string(wire),
		hex.EncodeToString(wire),
		base64.StdEncoding.EncodeToString(wire),
		base64.RawURLEncoding.EncodeToString(wire),
	)

	// Sanity check public key matches the private seed used above.
	var wantPub [relaykey.PublicKeySize]byte
	copy(wantPub[:], priv[ed25519.SeedSize:])
	if pub != wantPub {
		t.Fatalf("public key mismatch")
	}

	for _, out := range outputs {
		for _, needle := range needles {
			if needle != "" && strings.Contains(out, needle) {
				t.Fatalf("AB-21 private key material leaked in output")
			}
		}
	}
}
