package state

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"
)

func fixture(t testing.TB) (HMACKey, Record) {
	t.Helper()
	key, err := NewHMACKey(bytes.Repeat([]byte{0xa5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return key, Record{BootID: [16]byte{3}, NetworkID: "11111111-1111-4111-8111-111111111111", RecipientNodeID: "22222222-2222-4222-8222-222222222222", MachinePublicKey: [32]byte{4}, NodePublicKey: [32]byte{5}, LastObservedWallUnixNs: 123456789, RevisionFloor: 9, Pending: true, PendingCandidate: CandidateMeta{PolicyRevision: 9, HistoryEpoch: 2, Seq: 7, EnvelopeDigest: [32]byte{6}, AuthDigest: [32]byte{7}}, HasCommitted: true, CommittedInstall: CandidateMeta{PolicyRevision: 8, HistoryEpoch: 1, Seq: 6, EnvelopeDigest: [32]byte{8}, AuthDigest: [32]byte{9}}, ControllerOrigin: "https://controller.example"}
}

func TestRecordByteTable(t *testing.T) {
	key, rec := fixture(t)
	got, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatal(err)
	}
	// ADR-089: build the expected byte stream independently in field order.
	var b bytes.Buffer
	b.Write([]byte{'Z', 'H', 'N', 'M', 'A', 'P', 0, 0})
	fields := []any{uint16(2), uint8(1), uint8(1), uint32(354 + len(rec.ControllerOrigin)), rec.BootID, [16]byte{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, [16]byte{0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x42, 0x22, 0x82, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22}, rec.MachinePublicKey, rec.NodePublicKey, int64(123456789), uint64(9), uint64(9), uint64(2), uint64(7), rec.PendingCandidate.EnvelopeDigest, rec.PendingCandidate.AuthDigest, uint64(8), uint64(1), uint64(6), rec.CommittedInstall.EnvelopeDigest, rec.CommittedInstall.AuthDigest, uint16(len(rec.ControllerOrigin))}
	for _, field := range fields {
		if err := binary.Write(&b, binary.BigEndian, field); err != nil {
			t.Fatal(err)
		}
	}
	b.WriteString(rec.ControllerOrigin)
	mac := hmac.New(sha256.New, bytes.Repeat([]byte{0xa5}, 32))
	mac.Write([]byte("zedhub.agent/install-state/v2\x00"))
	mac.Write(b.Bytes())
	b.Write(mac.Sum(nil))
	if !bytes.Equal(got, b.Bytes()) {
		t.Fatal("record differs from ADR-089 byte table")
	}
	decoded, err := DecodeAndVerifyRecord(key, got, nil)
	if err != nil || !reflect.DeepEqual(*decoded, rec) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestAB04RecordTamperAndTruncation(t *testing.T) {
	key, rec := fixture(t)
	raw, err := EncodeRecord(key, rec)
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		b := bytes.Clone(raw)
		b[i] ^= 1
		if _, err := DecodeAndVerifyRecord(key, b, nil); err == nil {
			t.Fatalf("tamper accepted at %d", i)
		}
	}
	for n := 0; n < len(raw); n++ {
		if _, err := DecodeAndVerifyRecord(key, raw[:n], nil); err == nil {
			t.Fatalf("truncation accepted at %d", n)
		}
	}
	if _, err := DecodeAndVerifyRecord(key, append(raw, 0), nil); err == nil {
		t.Fatal("trailing byte accepted")
	}
	expected := ExpectedBinding{NetworkID: rec.NetworkID, RecipientNodeID: rec.RecipientNodeID, MachinePublicKey: rec.MachinePublicKey, NodePublicKey: rec.NodePublicKey, ControllerOrigin: "https://foreign.example"}
	if _, err := DecodeAndVerifyRecord(key, raw, &expected); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatal("foreign record accepted")
	}
}

func TestDecodeAndVerifyRecordUnsupportedVersions(t *testing.T) {
	key, _ := fixture(t)
	makeHeader := func(ver uint16, totalLen int) []byte {
		b := make([]byte, totalLen)
		copy(b[0:8], recordMagic[:])
		binary.BigEndian.PutUint16(b[8:10], ver)
		return b
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		want error
	}{
		{name: "version_0", raw: makeHeader(0, FixedRecordBytes+10), want: ErrUnsupportedVersion},
		{name: "legacy_v1_smaller_than_v2", raw: makeHeader(1, 200), want: ErrUnsupportedVersion},
		{name: "legacy_v1_in_v2_bounds", raw: makeHeader(1, FixedRecordBytes+10), want: ErrUnsupportedVersion},
		{name: "future_v3_short", raw: makeHeader(3, 16), want: ErrUnsupportedVersion},
		{name: "future_v3_in_v2_bounds", raw: makeHeader(3, FixedRecordBytes+10), want: ErrUnsupportedVersion},
		{name: "future_v3_larger_than_v2_max", raw: makeHeader(3, MaxRecordBytes+128), want: ErrUnsupportedVersion},
		{name: "too_short_for_header", raw: []byte{'Z', 'H', 'N', 'M', 'A', 'P', 0, 0, 0}, want: ErrCorruptRecord},
		{name: "bad_magic_with_v3", raw: func() []byte {
			b := makeHeader(3, FixedRecordBytes+10)
			b[0] = 'X'
			return b
		}(), want: ErrCorruptRecord},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeAndVerifyRecord(key, tc.raw, nil); !errors.Is(err, tc.want) {
				t.Fatalf("DecodeAndVerifyRecord error = %v, want %v", err, tc.want)
			}
		})
	}
}

func FuzzProtectedRecord(f *testing.F) {
	key, rec := fixture(f)
	raw, err := EncodeRecord(key, rec)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte{})
	f.Add(raw[:322])
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxRecordBytes+1 {
			return
		}
		got, err := DecodeAndVerifyRecord(key, b, nil)
		if err != nil {
			return
		}
		again, err := EncodeRecord(key, *got)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("accepted noncanonical record")
		}
	})
}

func FuzzUUIDDecoders(f *testing.F) {
	// Keep decoder inputs small: UUID and boot_id are fixed-width text fields.
	f.Add("11111111-1111-4111-8111-111111111111")
	f.Add(" 11111111-1111-4111-8111-111111111111\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 128 {
			return
		}
		got, uuidErr := ParseUUIDBytes(raw)
		boot, bootErr := ParseBootID(raw)
		if uuidErr == nil {
			canonical := FormatUUIDBytes(got)
			again, err := ParseUUIDBytes(canonical)
			if err != nil || again != got || canonical != raw {
				t.Fatalf("UUID decoder is not canonical: %q", raw)
			}
		}
		if bootErr == nil {
			canonical := FormatUUIDBytes(boot)
			again, err := ParseBootID(canonical)
			if err != nil || again != boot {
				t.Fatalf("boot ID decoder failed canonical round trip for %q", raw)
			}
		}
	})
}
