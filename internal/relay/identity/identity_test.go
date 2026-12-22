package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relayproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func syntheticSeedBytes() [SeedSize]byte {
	// Split literal canary so scanners never match a contiguous secret token.
	partA := "SYNTH_ID_"
	partB := "SEED_CANARY_"
	partC := "0123456789x"
	var seed [SeedSize]byte
	copy(seed[:], partA+partB+partC)
	return seed
}

func TestIdentity_RedactionEveryVerbAndSlog(t *testing.T) {
	seed := syntheticSeedBytes()
	id, err := fromSeed(seed)
	if err != nil {
		t.Fatalf("fromSeed: %v", err)
	}
	type holder struct {
		id Identity
	}
	h := holder{id: id}

	hexCanary := hex.EncodeToString(seed[:])
	b64Canary := base64.RawURLEncoding.EncodeToString(seed[:])
	strCanaryA := "SYNTH_" + "ID_SEED"
	strCanaryB := "CANARY_" + "0123456789x"

	var textLog, jsonLog bytes.Buffer
	slog.New(slog.NewTextHandler(&textLog, nil)).Info("identity", "key", id, "wrap", h)
	slog.New(slog.NewJSONHandler(&jsonLog, nil)).Info("identity", "key", id, "wrap", h)

	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%b", "%o", "%p", "%T", "%g", "%f"}
	var outputs []string
	for _, verb := range verbs {
		outputs = append(outputs, fmt.Sprintf(verb, id))
		outputs = append(outputs, fmt.Sprintf(verb, &id))
		outputs = append(outputs, fmt.Sprintf(verb, h))
	}
	outputs = append(outputs, id.String(), id.GoString(), textLog.String(), jsonLog.String())

	for _, out := range outputs {
		for _, needle := range []string{strCanaryA, strCanaryB, hexCanary, strings.ToUpper(hexCanary), b64Canary} {
			if strings.Contains(out, needle) {
				t.Fatalf("identity secret leaked in output %q", out)
			}
		}
	}
}

func TestIdentity_LoadFromBytesPublicKeyAndSign(t *testing.T) {
	for _, badLen := range []int{0, 1, SeedSize - 1, SeedSize + 1, 64} {
		if _, err := loadFromBytes(make([]byte, badLen)); !errors.Is(err, ErrInvalidCustody) {
			t.Fatalf("loadFromBytes len=%d err=%v, want ErrInvalidCustody", badLen, err)
		}
	}

	seed := syntheticSeedBytes()
	id, err := loadFromBytes(seed[:])
	if err != nil {
		t.Fatalf("loadFromBytes valid: %v", err)
	}
	pub := id.PublicKey()
	b64 := id.PublicKeyBase64()
	if strings.Contains(b64, "=") || strings.ContainsAny(b64, "+/") {
		t.Fatalf("PublicKeyBase64 not unpadded base64url: %q", b64)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil || !bytes.Equal(decoded, pub[:]) {
		t.Fatalf("PublicKeyBase64 decode mismatch: err=%v", err)
	}

	var nonce [relayproto.NonceSize]byte
	for i := range nonce {
		nonce[i] = byte(i + 5)
	}
	params := relayproto.ChallengeTranscriptParams{
		ControllerID:  "controller.test",
		RelayID:       "55555555-5555-4555-8555-555555555555",
		Nonce:         nonce,
		SelectedMajor: 1,
		SelectedMinor: 0,
	}
	sig, err := id.Sign(params)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := relayproto.VerifyChallenge(pub, params, sig); err != nil {
		t.Fatalf("VerifyChallenge: %v", err)
	}

	// Relay identity signature must never verify as a node challenge signature.
	nodeTranscript, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		MachinePubKey: pub,
		ControllerID:  "controller.test",
		NetworkID:     "11111111-1111-4111-8111-111111111111",
		NodeID:        "55555555-5555-4555-8555-555555555555",
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ed25519.Verify(pub[:], nodeTranscript, sig[:]) {
		t.Fatal("relay identity signature verified as node challenge proof")
	}

	// Invalid transcript params refused.
	badParams := params
	badParams.SelectedMajor = 2
	if _, err := id.Sign(badParams); err == nil {
		t.Fatal("Sign accepted unsupported version")
	}

	// Zeroed and uninitialized identities refuse to sign.
	var zero Identity
	if _, err := zero.Sign(params); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("zero Identity.Sign err=%v, want ErrUninitialized", err)
	}
	id.Zero()
	if _, err := id.Sign(params); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("zeroed Identity.Sign err=%v, want ErrUninitialized", err)
	}
}

func TestIdentity_NonLinuxUnsupported(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux test")
	}
	if _, err := LoadOrCreate(t.TempDir()); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("LoadOrCreate on %s err=%v, want ErrUnsupportedPlatform", runtime.GOOS, err)
	}
}
