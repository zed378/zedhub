package relayproto

import (
	"bytes"
	"io"
	"testing"

	"github.com/zed378/zedhub/internal/relaytoken"
)

func FuzzDecodeRelayFrame(f *testing.F) {
	// Seed valid frames and edge-case headers.
	ch, err := EncodeClientHello(ClientHelloFrame{MinMajor: 1, MaxMajor: 1, MinMinor: 0, MaxMinor: 0})
	if err == nil {
		var w sliceRecordWriter
		_ = WriteFrame(&w, ch)
		if len(w.writes) == 1 {
			f.Add(w.writes[0], uint8(PhaseWaitHello), uint8(DirectionAgentToRelay), uint8(1))
		}
	}
	tok := makeFrameToken(relaytoken.MinWireBytes, 0x33)
	pa, err := EncodePairAdmit(PairAdmitFrame{TokenWire: tok})
	if err == nil {
		var w sliceRecordWriter
		_ = WriteFrame(&w, pa)
		if len(w.writes) == 1 {
			f.Add(w.writes[0], uint8(PhaseActive), uint8(DirectionAgentToRelay), uint8(7))
		}
	}
	f.Add([]byte{RelayFrameVersion, byte(FrameTypeDataSend), 0xFF, 0xFF}, uint8(PhaseActive), uint8(DirectionAgentToRelay), uint8(1))
	f.Add([]byte{0x02, byte(FrameTypePing), 0x00, 0x08}, uint8(PhaseActive), uint8(DirectionAgentToRelay), uint8(2))
	f.Add([]byte{}, uint8(PhaseWaitHello), uint8(DirectionAgentToRelay), uint8(1))

	f.Fuzz(func(t *testing.T, data []byte, phaseRaw, dirRaw, chunkRaw uint8) {
		phase := Phase(phaseRaw%4 + 1)
		dir := Direction(dirRaw % 3)
		chunk := int(chunkRaw%16) + 1
		if len(data) > 4096 {
			data = data[:4096]
		}

		// Use bytes.Reader sliced by chunked wrapper without custom EOF error.
		r := &fuzzChunkReader{data: data, chunk: chunk}
		frame, err := ReadFrameFrom(r, phase, dir)
		if err != nil {
			// Also ensure ReadFrame never panics on the same input.
			_, _ = ReadFrame(bytes.NewReader(data), phase)
			return
		}
		if len(frame.Payload) > MaxFramePayloadBytes {
			t.Fatalf("decoded payload exceeded cap: %d", len(frame.Payload))
		}

		// Exercise typed decoder for every recognized frame type.
		switch frame.Type {
		case FrameTypeClientHello:
			_, _ = DecodeClientHello(frame.Payload)
		case FrameTypeServerHello:
			_, _ = DecodeServerHello(frame.Payload)
		case FrameTypeClientAuth:
			_, _ = DecodeClientAuth(frame.Payload)
		case FrameTypeServerAuthOK:
			_, _ = DecodeServerAuthOK(frame.Payload)
		case FrameTypePairAdmit:
			_, _ = DecodePairAdmit(frame.Payload)
		case FrameTypePairAdmitted:
			_, _ = DecodePairAdmitted(frame.Payload)
		case FrameTypePairClosed:
			_, _ = DecodePairClosed(frame.Payload)
		case FrameTypeDataSend:
			_, _ = DecodeDataSend(frame.Payload)
		case FrameTypeDataRecv:
			_, _ = DecodeDataRecv(frame.Payload)
		case FrameTypePing:
			_, _ = DecodePing(frame.Payload)
		case FrameTypePong:
			_, _ = DecodePong(frame.Payload)
		case FrameTypeClose:
			_, _ = DecodeClose(frame.Payload)
		default:
			t.Fatalf("ReadFrameFrom returned unknown frame type: 0x%02x", frame.Type)
		}

		// Valid framed output must round-trip cleanly through WriteFrameAs.
		var w sliceRecordWriter
		if err := WriteFrameAs(&w, dir, frame); err != nil {
			t.Fatalf("WriteFrameAs failed for accepted frame type=0x%02x: %v", frame.Type, err)
		}
		if len(w.writes) != 1 {
			t.Fatalf("WriteFrameAs emitted %d writes, want 1", len(w.writes))
		}
	})
}

type fuzzChunkReader struct {
	data  []byte
	pos   int
	chunk int
}

func (r *fuzzChunkReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	step := r.chunk
	if step > len(p) {
		step = len(p)
	}
	if rem := len(r.data) - r.pos; step > rem {
		step = rem
	}
	n := copy(p[:step], r.data[r.pos:r.pos+step])
	r.pos += n
	return n, nil
}

func FuzzDecodeProofTranscript(f *testing.F) {
	raw, err := BuildProofTranscript(syntheticProofParams())
	if err == nil {
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add([]byte(ProofTranscriptDomain))

	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := DecodeProofTranscript(data)
		if err != nil {
			return
		}
		rebuilt, err := BuildProofTranscript(p)
		if err != nil {
			t.Fatalf("BuildProofTranscript failed after DecodeProofTranscript: %v", err)
		}
		if !bytes.Equal(rebuilt, data) {
			t.Fatal("proof transcript round-trip mismatch")
		}
	})
}
