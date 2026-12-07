package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestGenerateAndSignChallenge(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("Generate returned an error")
	}
	public := identity.PublicKeys()
	if len(public.Machine) != ed25519.PublicKeySize {
		t.Fatal("machine public key has the wrong size")
	}
	if !ed25519.Verify(public.Machine[:], []byte("synthetic challenge"), identity.SignChallenge([]byte("synthetic challenge"))) {
		t.Fatal("signature did not verify with the exported public key")
	}
	if len(public.Node) != 32 || bytes.Equal(public.Node[:], make([]byte, 32)) {
		t.Fatal("node public key is invalid")
	}
	if len(public.Disco) != 32 || bytes.Equal(public.Disco[:], make([]byte, 32)) {
		t.Fatal("disco public key is invalid")
	}
	if identity.NodeKeyCreatedAt().IsZero() || !identity.NodeKeyExpiresAt().After(identity.NodeKeyCreatedAt()) {
		t.Fatal("node key validity metadata is missing")
	}
}

// AB-02: a proof authenticates only its machine key and exact challenge bytes;
// freshness and cross-session replay are enforced by the challenge service.
func TestAB02_MachineProofRejectsWrongKeyAndTampering(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	other, err := Generate()
	if err != nil {
		t.Fatal("generate other synthetic identity")
	}
	challenge := []byte("synthetic challenge")
	signature := identity.SignChallenge(challenge)
	public, otherPublic := identity.PublicKeys(), other.PublicKeys()
	if !ed25519.Verify(public.Machine[:], challenge, signature) {
		t.Fatal("unmodified proof rejected")
	}
	if ed25519.Verify(otherPublic.Machine[:], challenge, signature) {
		t.Fatal("proof authenticated another machine")
	}
	if ed25519.Verify(public.Machine[:], []byte("modified challenge"), signature) {
		t.Fatal("proof authenticated a modified challenge")
	}
	signature[0] ^= 1
	if ed25519.Verify(public.Machine[:], challenge, signature) {
		t.Fatal("modified proof authenticated")
	}
}

// AB-21 covers copied values as well as the pointer returned by Generate.
func TestIdentityValueFormattingRedactsPrivateMaterial(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	for _, value := range []any{identity, *identity, struct{ Identity Identity }{*identity}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
			output := fmt.Sprintf(format, value)
			if !strings.Contains(output, "[REDACTED]") {
				t.Fatal("identity value formatting was not redacted")
			}
		}
		output, err := json.Marshal(value)
		if err != nil || !bytes.Contains(output, []byte("[REDACTED]")) {
			t.Fatal("identity value JSON was not redacted")
		}
	}
}

func TestIdentityFormattingRedactsPrivateMaterial(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("Generate returned an error")
	}
	public := identity.PublicKeys()
	for _, output := range []string{
		fmt.Sprint(identity), fmt.Sprintf("%+v", identity), fmt.Sprintf("%#v", identity),
		fmt.Sprintf("%x", identity), fmt.Sprintf("%s", identity),
	} {
		if bytes.Contains([]byte(output), public.Machine[:]) || bytes.Contains([]byte(output), public.Node[:]) || bytes.Contains([]byte(output), public.Disco[:]) {
			t.Fatal("formatted identity contains a key byte sequence")
		}
		if output != "[REDACTED]" {
			t.Fatal("formatted identity was not structurally redacted")
		}
	}
	text, err := identity.MarshalText()
	if err != nil || string(text) != "[REDACTED]" {
		t.Fatal("text marshaling did not redact the identity")
	}
	if value := identity.LogValue().Resolve(); value.Kind() != slog.KindString || value.String() != "[REDACTED]" {
		t.Fatal("structured logging did not redact the identity")
	}
}

func TestIdentityPublicKeysDoNotExposeMutableStorage(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("Generate returned an error")
	}
	first := identity.PublicKeys()
	first.Machine[0] ^= 0xff
	second := identity.PublicKeys()
	if bytes.Equal(first.Machine[:], second.Machine[:]) {
		t.Fatal("mutating exported public keys changed the identity")
	}
}

func FuzzIdentityFormatting(f *testing.F) {
	f.Add("v")
	f.Add("#x")
	f.Add("+q")
	f.Fuzz(func(t *testing.T, verb string) {
		identity, err := Generate()
		if err != nil {
			t.Fatal("Generate returned an error")
		}
		for _, output := range []string{fmt.Sprint(identity), fmt.Sprintf("%+v", identity), fmt.Sprintf("%#v", identity), fmt.Sprintf("%x", identity), fmt.Sprintf("%s", identity), fmt.Sprintf("%q", identity), fmt.Sprintf("%"+verb, identity)} {
			assertNoPrivateBytes(t, identity, output)
		}
	})
}

func assertNoPrivateBytes(t *testing.T, identity *Identity, output string) {
	t.Helper()
	for _, private := range [][]byte{identity.privateMaterial().machinePrivate, identity.privateMaterial().machinePrivate[:ed25519.SeedSize], identity.privateMaterial().nodePrivate[:], identity.privateMaterial().discoPrivate[:]} {
		for _, encoded := range []string{string(private), hex.EncodeToString(private), base64.StdEncoding.EncodeToString(private), base64.RawStdEncoding.EncodeToString(private), fmt.Sprintf("%d", private)} {
			if strings.Contains(output, encoded) {
				t.Fatal("diagnostic exposed synthetic private material")
			}
		}
	}
}

// AB-21: fmt reflection skips methods on an unexported containing field.
func TestIdentityUnexportedContainerNoPrivateLeak(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	container := struct{ identity Identity }{*identity}
	for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
		t.Run(format, func(t *testing.T) { assertNoPrivateBytes(t, identity, fmt.Sprintf(format, container)) })
	}
}

// P1-02: both X25519 roles support the same standard shared-secret operation.
func TestX25519SharedSecrets(t *testing.T) {
	first, err := Generate()
	if err != nil {
		t.Fatal("generate first synthetic identity")
	}
	second, err := Generate()
	if err != nil {
		t.Fatal("generate second synthetic identity")
	}
	for _, pair := range [][2][32]byte{{first.privateMaterial().nodePrivate, second.privateMaterial().nodePrivate}, {first.privateMaterial().discoPrivate, second.privateMaterial().discoPrivate}} {
		a, err := ecdh.X25519().NewPrivateKey(pair[0][:])
		if err != nil {
			t.Fatal("construct first X25519 key")
		}
		b, err := ecdh.X25519().NewPrivateKey(pair[1][:])
		if err != nil {
			t.Fatal("construct second X25519 key")
		}
		ab, err := a.ECDH(b.PublicKey())
		if err != nil {
			t.Fatal("derive first shared secret")
		}
		ba, err := b.ECDH(a.PublicKey())
		if err != nil || !bytes.Equal(ab, ba) || bytes.Equal(ab, make([]byte, 32)) {
			t.Fatal("X25519 shared secrets disagree")
		}
	}
}
