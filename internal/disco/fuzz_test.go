package disco

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func FuzzDiscoClassify(f *testing.F) {
	valid := make([]byte, WireBytes)
	copy(valid[:4], Magic[:])
	valid[4] = Version
	valid[5] = Flags
	f.Add(valid)
	f.Add([]byte("ZHD1"))
	f.Add([]byte{})
	f.Add(make([]byte, 32))
	f.Add([]byte{0x01, 0x00, 0x00, 0x00})
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42})
	f.Fuzz(func(t *testing.T, data []byte) {
		kind := Classify(data)
		if kind == KindV1 {
			if len(data) != WireBytes || !bytes.Equal(data[:4], Magic[:]) || data[4] != Version || data[5] != Flags {
				t.Fatalf("KindV1 invariant violated for len=%d", len(data))
			}
		}
		if kind == KindNone && len(data) >= 4 && bytes.Equal(data[:4], Magic[:]) {
			t.Fatal("ZHD1 packet classified as KindNone")
		}
		if kind == KindMalformed && (len(data) < 4 || !bytes.Equal(data[:4], Magic[:])) {
			t.Fatal("non-ZHD1 packet classified as KindMalformed")
		}
	})
}

func FuzzDiscoDecode(f *testing.F) {
	valid := make([]byte, WireBytes)
	copy(valid[:4], Magic[:])
	valid[4] = Version
	valid[5] = Flags
	for i := 6; i < 38; i++ {
		valid[i] = 0x01
	}
	f.Add(valid)
	f.Add(valid[:WireBytes-1])
	f.Add(append(append([]byte(nil), valid...), 0))
	f.Add(make([]byte, WireBytes))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := DecodeEnvelope(data)
		if err != nil {
			if err != ErrMalformed {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if len(data) != WireBytes {
			t.Fatalf("accepted non-%d byte envelope: %d", WireBytes, len(data))
		}
		reencoded, err := EncodeEnvelope(env)
		if err != nil {
			t.Fatalf("EncodeEnvelope failed on decoded envelope: %v", err)
		}
		if !bytes.Equal(reencoded[:], data) {
			t.Fatal("envelope round-trip mismatch")
		}
	})
}

func FuzzDiscoPlaintext(f *testing.F) {
	ping, err := EncodePlaintext(Plaintext{
		Type:            MessagePing,
		TxID:            TransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	})
	if err != nil {
		f.Fatal(err)
	}
	pong, err := EncodePlaintext(Plaintext{
		Type:            MessagePong,
		TxID:            TransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
		Observed:        netip.MustParseAddrPort("198.51.100.42:41000"),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ping[:])
	f.Add(pong[:])
	f.Add(make([]byte, PlaintextBytes))
	f.Add([]byte{0x02})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := DecodePlaintext(data)
		if err != nil {
			if err != ErrMalformed {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if len(data) != PlaintextBytes {
			t.Fatalf("accepted non-%d byte plaintext: %d", PlaintextBytes, len(data))
		}
		if p.ProbeSeq == 0 || binary.BigEndian.Uint64(data[21:29]) == 0 {
			t.Fatal("accepted probe_seq == 0")
		}
		reencoded, err := EncodePlaintext(p)
		if err != nil {
			t.Fatalf("EncodePlaintext failed on decoded plaintext: %v", err)
		}
		if !bytes.Equal(reencoded[:], data) {
			t.Fatal("plaintext round-trip mismatch")
		}
	})
}
