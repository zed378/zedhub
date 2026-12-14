package preauthkey

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestGenerateUsesCanonicalWireForm(t *testing.T) {
	seed := bytes.Repeat([]byte{0x5a}, keySize)
	key, err := generate(bytes.NewReader(seed))
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	wire := key.WireValue()
	if len(wire) != 48 || !strings.HasPrefix(wire, prefix) {
		t.Fatalf("generated wire form has length %d and expected prefix %t", len(wire), strings.HasPrefix(wire, prefix))
	}
	if strings.Contains(wire, "=") {
		t.Fatal("generated wire form is padded")
	}
	parsed, err := Parse(wire)
	if err != nil {
		t.Fatalf("parse generated key: %v", err)
	}
	if parsed.WireValue() != key.WireValue() {
		t.Fatal("parsed key does not match generated key")
	}
}

func TestGenerateUsesCryptoRand(t *testing.T) {
	key, err := Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if _, err := Parse(key.WireValue()); err != nil {
		t.Fatalf("parse generated key: %v", err)
	}
}

func TestParseRejectsMalformedAndOversizedValues(t *testing.T) {
	valid := syntheticWire()
	wrongPrefix := "zz" + valid[2:]
	wrongLength := valid[:len(valid)-1]
	wrongAlphabet := valid[:len(valid)-1] + "!"
	tooLong := strings.Repeat("x", maxWireBytes+1)

	for name, input := range map[string]string{
		"empty":          "",
		"prefix only":    prefix,
		"wrong prefix":   wrongPrefix,
		"wrong length":   wrongLength,
		"wrong alphabet": wrongAlphabet,
		"oversized":      tooLong,
	} {
		t.Run(name, func(t *testing.T) {
			key, err := Parse(input)
			if !errors.Is(err, ErrInvalid) {
				t.Fatal("Parse did not classify malformed input as ErrInvalid")
			}
			if key.WireValue() != "" {
				t.Fatal("Parse returned usable credential material with an error")
			}
		})
	}
}

func TestParseRejectsNonCanonicalTrailingBits(t *testing.T) {
	valid := syntheticWire()
	payload := valid[len(prefix):]
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for _, candidate := range alphabet {
		if byte(candidate) == payload[len(payload)-1] {
			continue
		}
		variant := prefix + payload[:len(payload)-1] + string(candidate)
		decoded, err := base64.RawURLEncoding.DecodeString(variant[len(prefix):])
		if err == nil && len(decoded) == keySize && base64.RawURLEncoding.EncodeToString(decoded) != variant[len(prefix):] {
			key, err := Parse(variant)
			if !errors.Is(err, ErrInvalid) || key.WireValue() != "" {
				t.Fatal("Parse did not reject non-zero trailing bits without credential material")
			}
			return
		}
	}
	t.Fatal("could not construct a non-canonical encoding variant")
}

func TestSecretFormattingErrorsAndSlogAreRedacted(t *testing.T) {
	key, err := generate(bytes.NewReader(bytes.Repeat([]byte{0x6b}, keySize)))
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	secret := key.WireValue()

	formatted := fmt.Sprintf("%s %#v %+v", key, key, key)
	if strings.Contains(formatted, secret) {
		t.Fatal("formatted key disclosed the secret")
	}
	_, parseErr := Parse(secret + "x")
	if parseErr == nil || strings.Contains(fmt.Sprintf("%+v", parseErr), secret) {
		t.Fatal("parse error was missing or disclosed the secret")
	}

	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, nil))
	logger.Info("credential", slog.Any("preauth_key", key), slog.Any("error", parseErr))
	if strings.Contains(output.String(), secret) {
		t.Fatal("slog output disclosed the secret")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(syntheticWire())
	f.Add("")
	f.Add(prefix)
	f.Add(strings.Repeat("x", maxWireBytes+1))
	f.Fuzz(func(t *testing.T, input string) {
		key, err := Parse(input)
		if err != nil {
			return
		}
		wire := key.WireValue()
		if len(wire) != 48 || !strings.HasPrefix(wire, prefix) || strings.Contains(wire, "=") {
			t.Fatal("Parse returned a non-canonical key")
		}
		roundTrip, err := Parse(wire)
		if err != nil || roundTrip.WireValue() != key.WireValue() {
			t.Fatal("parsed key did not round-trip")
		}
	})
}

func syntheticWire() string {
	return prefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x37}, keySize))
}

// fmt does not call redaction methods on unexported fields, so the secret bytes
// themselves must be unreachable by reflection (AB-21).
func TestKeyRedactedInsideUnexportedField(t *testing.T) {
	key, err := generate(strings.NewReader(strings.Repeat("A", keySize)))
	if err != nil {
		t.Fatal(err)
	}
	holder := struct{ secret Key }{secret: key}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
		out := fmt.Sprintf(verb, holder) + fmt.Sprintf(verb, &holder)
		for _, leak := range []string{"65 65 65", "0x41, 0x41", "AAAA", "414141"} {
			if strings.Contains(out, leak) {
				t.Fatalf("verb %s exposed secret bytes", verb)
			}
		}
	}
}

func TestZeroKeyHasNoWireValue(t *testing.T) {
	var key Key
	if got := key.WireValue(); got != "" {
		t.Fatalf("zero key produced a %d byte wire value", len(got))
	}
	nilInner := Key{secret: new(*[keySize]byte)}
	if got := nilInner.WireValue(); got != "" {
		t.Fatalf("nil-inner key produced a %d byte wire value", len(got))
	}
}
