package state

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
)

// ADR-058/AB-13: a valid MAC never substitutes for the local identity binding.
func TestAB13_ProtectedRecordRejectsEveryForeignBinding(t *testing.T) {
	key, rec := fixture(t)
	raw, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatal(err)
	}
	binding := ExpectedBinding{NetworkID: rec.NetworkID, RecipientNodeID: rec.RecipientNodeID, MachinePublicKey: rec.MachinePublicKey, NodePublicKey: rec.NodePublicKey, ControllerOrigin: rec.ControllerOrigin}
	if got, err := DecodeAndVerifyRecord(key, raw, &binding); err != nil || !reflect.DeepEqual(got, &rec) {
		t.Fatalf("matching binding rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*ExpectedBinding)
	}{
		{"network", func(b *ExpectedBinding) { b.NetworkID = "33333333-3333-4333-8333-333333333333" }},
		{"node", func(b *ExpectedBinding) { b.RecipientNodeID = "33333333-3333-4333-8333-333333333333" }},
		{"machine-key", func(b *ExpectedBinding) { b.MachinePublicKey[0] ^= 1 }},
		{"node-key", func(b *ExpectedBinding) { b.NodePublicKey[0] ^= 1 }},
		{"controller", func(b *ExpectedBinding) { b.ControllerOrigin = "https://foreign.example" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := binding
			tc.change(&foreign)
			if got, err := DecodeAndVerifyRecord(key, raw, &foreign); !errors.Is(err, ErrIdentityMismatch) || got != nil {
				t.Fatalf("foreign binding returned state: %v", err)
			}
		})
	}
}

// ADR-089/AB-04/AB-13: authenticate malformed payloads so these cases exercise
// semantic rejection rather than stopping at an invalid MAC.
func TestAB04_AB13_ProtectedRecordRejectsAuthenticatedInvalidFields(t *testing.T) {
	key, rec := fixture(t)
	raw, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func([]byte)
	}{
		{"pending-flag", func(b []byte) { b[10] = 2 }},
		{"committed-flag", func(b []byte) { b[11] = 2 }},
		{"hidden-pending", func(b []byte) { b[10] = 0 }},
		{"hidden-committed", func(b []byte) { b[11] = 0 }},
		{"zero-machine-key", func(b []byte) { clear(b[64:96]) }},
		{"zero-node-key", func(b []byte) { clear(b[96:128]) }},
		{"negative-wall-clock", func(b []byte) { binary.BigEndian.PutUint64(b[128:136], 1<<63) }},
		{"floor-below-candidates", func(b []byte) { binary.BigEndian.PutUint64(b[136:144], 7) }},
		{"pending-revision-zero", func(b []byte) { clear(b[144:152]) }},
		{"pending-epoch-zero", func(b []byte) { clear(b[152:160]) }},
		{"pending-sequence-zero", func(b []byte) { clear(b[160:168]) }},
		{"committed-revision-zero", func(b []byte) { clear(b[232:240]) }},
		{"committed-epoch-zero", func(b []byte) { clear(b[240:248]) }},
		{"committed-sequence-zero", func(b []byte) { clear(b[248:256]) }},
		{"origin-length-zero", func(b []byte) { clear(b[320:322]) }},
		{"origin-length-mismatch", func(b []byte) { binary.BigEndian.PutUint16(b[320:322], 1) }},
		{"origin-invalid-utf8", func(b []byte) { b[322] = 0xff }},
		{"origin-control-character", func(b []byte) { b[322] = '\n' }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed := bytes.Clone(raw)
			tc.change(malformed)
			mac := hmac.New(sha256.New, bytes.Repeat([]byte{0xa5}, HMACKeySize))
			_, _ = mac.Write([]byte("zedhub.agent/install-state/v2\x00"))
			_, _ = mac.Write(malformed[:len(malformed)-sha256.Size])
			copy(malformed[len(malformed)-sha256.Size:], mac.Sum(nil))
			if got, err := DecodeAndVerifyRecord(key, malformed, nil); !errors.Is(err, ErrCorruptRecord) || got != nil {
				t.Fatalf("authenticated invalid record returned state: %v", err)
			}
		})
	}
}

func TestAB04_AB13_ProtectedRecordRejectsUnsupportedVersions(t *testing.T) {
	key, rec := fixture(t)
	raw, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint16{0, 1, FormatVersion + 1, 65535} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			unsupported := bytes.Clone(raw)
			binary.BigEndian.PutUint16(unsupported[8:10], version)
			if got, err := DecodeAndVerifyRecord(key, unsupported, nil); !errors.Is(err, ErrUnsupportedVersion) || got != nil {
				t.Fatalf("unsupported version returned state: %v", err)
			}
		})
	}
}

func TestAB04_AB13_ProtectedRecordRejectsWrongKeyAndOversize(t *testing.T) {
	key, rec := fixture(t)
	raw, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := NewHMACKey(bytes.Repeat([]byte{0xb6}, HMACKeySize))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  HMACKey
		raw  []byte
		want error
	}{
		{"wrong-key", wrong, raw, ErrInvalidMAC},
		{"missing-key", HMACKey{}, raw, ErrKeyCorruptOrMissing},
		{"over-limit", key, make([]byte, MaxRecordBytes+1), ErrCorruptRecord},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := DecodeAndVerifyRecord(tc.key, tc.raw, nil); !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("invalid record returned state: %v", err)
			}
		})
	}
}

// AB-21: key formatting and telemetry must redact synthetic secret bytes even
// when a caller chooses a diagnostic representation instead of String().
func TestAB21_ProtectedRecordHMACKeyRedaction(t *testing.T) {
	raw := bytes.Repeat([]byte{'S'}, HMACKeySize)
	key, err := NewHMACKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	outputs := []string{}
	for _, verb := range []string{"%s", "%v", "%+v", "%#v", "%x", "%q"} {
		outputs = append(outputs, fmt.Sprintf(verb, key))
	}
	encoded, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, string(encoded))
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("state", "key", key)
	outputs = append(outputs, logs.String())
	for i, output := range outputs {
		if !strings.Contains(output, diag.Redacted) {
			t.Fatalf("representation %d omitted redaction", i)
		}
		for _, secret := range []string{string(raw), hex.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw)} {
			if strings.Contains(output, secret) {
				t.Fatalf("representation %d disclosed synthetic key", i)
			}
		}
	}
}
