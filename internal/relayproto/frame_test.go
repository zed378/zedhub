package relayproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	frameTestRelayID = "55555555-5555-4555-8555-555555555555"
)

func fillPattern(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func makeFrameToken(n int, fill byte) []byte {
	return bytes.Repeat([]byte{fill}, n)
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

type countingErrReader struct {
	data  []byte
	pos   int
	reads int
	err   error
}

func (r *countingErrReader) Read(p []byte) (int, error) {
	r.reads++
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

type sliceRecordWriter struct {
	writes [][]byte
	short  int
	err    error
}

func (w *sliceRecordWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(p))
	if w.err != nil {
		return 0, w.err
	}
	if w.short > 0 && w.short <= len(p) {
		return len(p) - w.short, nil
	}
	return len(p), nil
}

func mustWriteFrameBytes(t *testing.T, f Frame) []byte {
	t.Helper()
	var w sliceRecordWriter
	if err := WriteFrame(&w, f); err != nil {
		t.Fatalf("WriteFrame(type=0x%02x): %v", f.Type, err)
	}
	if len(w.writes) != 1 {
		t.Fatalf("WriteFrame wrote %d chunks, want 1", len(w.writes))
	}
	return w.writes[0]
}

func assertNoErrorData(t *testing.T, err error, sentinel error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %v, got nil", sentinel)
	}
	if err != sentinel {
		t.Fatalf("expected exact sentinel %q, got %q", sentinel, err)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("errors.Is(%v, %v) = false", err, sentinel)
	}
}

func TestRelayFrame_RoundTripAndFragmentedReads(t *testing.T) {
	var nonce [RelayServerNonceSize]byte
	copy(nonce[:], fillPattern(0x10, RelayServerNonceSize))
	var sig [SignatureSize]byte
	copy(sig[:], fillPattern(0x20, SignatureSize))
	var pubA, pubB [RelayNodePubKeySize]byte
	copy(pubA[:], fillPattern(0x30, RelayNodePubKeySize))
	copy(pubB[:], fillPattern(0x50, RelayNodePubKeySize))
	var opaque [RelayPingOpaqueSize]byte
	copy(opaque[:], fillPattern(0x70, RelayPingOpaqueSize))

	minTok := makeFrameToken(relaytoken.MinWireBytes, 0xA1)
	maxTok := makeFrameToken(relaytoken.MaxWireBytes, 0xB2)
	minWG := fillPattern(0x40, MinRelayPacketBytes)
	maxWG := fillPattern(0x60, MaxRelayPacketBytes)

	cases := []struct {
		name  string
		phase Phase
		dir   Direction
		build func() (Frame, error)
		check func(t *testing.T, payload []byte)
	}{
		{
			name:  "CLIENT_HELLO",
			phase: PhaseWaitHello,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodeClientHello(ClientHelloFrame{
					MinMajor: RelaySupportedMajor,
					MaxMajor: RelaySupportedMajor,
					MinMinor: RelaySupportedMinor,
					MaxMinor: RelaySupportedMinor,
				})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeClientHello(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.MinMajor != 1 || got.MaxMajor != 1 || got.MinMinor != 0 || got.MaxMinor != 0 {
					t.Fatalf("unexpected ClientHello: %+v", got)
				}
			},
		},
		{
			name:  "SERVER_HELLO",
			phase: PhaseWaitHello,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodeServerHello(ServerHelloFrame{
					SelectedMajor: RelaySupportedMajor,
					SelectedMinor: RelaySupportedMinor,
					ServerNonce:   nonce,
					RelayID:       frameTestRelayID,
				})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeServerHello(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.SelectedMajor != 1 || got.SelectedMinor != 0 || got.ServerNonce != nonce || got.RelayID != frameTestRelayID {
					t.Fatalf("unexpected ServerHello: %+v", got)
				}
			},
		},
		{
			name:  "CLIENT_AUTH_min_token",
			phase: PhaseWaitAuth,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodeClientAuth(ClientAuthFrame{TokenWire: minTok, ProofSig: sig})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeClientAuth(p)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.TokenWire, minTok) || got.ProofSig != sig {
					t.Fatal("ClientAuth min token mismatch")
				}
			},
		},
		{
			name:  "CLIENT_AUTH_max_token",
			phase: PhaseWaitAuth,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodeClientAuth(ClientAuthFrame{TokenWire: maxTok, ProofSig: sig})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeClientAuth(p)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.TokenWire, maxTok) || got.ProofSig != sig {
					t.Fatal("ClientAuth max token mismatch")
				}
			},
		},
		{
			name:  "SERVER_AUTH_OK",
			phase: PhaseWaitAuth,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodeServerAuthOK(ServerAuthOKFrame{DestNodePubKey: pubB, SessionMaxUnix: 1766448000})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeServerAuthOK(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.DestNodePubKey != pubB || got.SessionMaxUnix != 1766448000 {
					t.Fatalf("unexpected ServerAuthOK: %+v", got)
				}
			},
		},
		{
			name:  "PAIR_ADMIT_min_token",
			phase: PhaseActive,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodePairAdmit(PairAdmitFrame{TokenWire: minTok})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePairAdmit(p)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.TokenWire, minTok) {
					t.Fatal("PairAdmit min token mismatch")
				}
			},
		},
		{
			name:  "PAIR_ADMIT_max_token",
			phase: PhaseActive,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodePairAdmit(PairAdmitFrame{TokenWire: maxTok})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePairAdmit(p)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.TokenWire, maxTok) {
					t.Fatal("PairAdmit max token mismatch")
				}
			},
		},
		{
			name:  "PAIR_ADMITTED",
			phase: PhaseActive,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodePairAdmitted(PairAdmittedFrame{DestNodePubKey: pubB, SessionMaxUnix: 1766448300})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePairAdmitted(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.DestNodePubKey != pubB || got.SessionMaxUnix != 1766448300 {
					t.Fatalf("unexpected PairAdmitted: %+v", got)
				}
			},
		},
		{
			name:  "PAIR_CLOSED",
			phase: PhaseActive,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodePairClosed(PairClosedFrame{DestNodePubKey: pubB, Reason: PairClosedReasonRevoked})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePairClosed(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.DestNodePubKey != pubB || got.Reason != PairClosedReasonRevoked {
					t.Fatalf("unexpected PairClosed: %+v", got)
				}
			},
		},
		{
			name:  "DATA_SEND_min",
			phase: PhaseActive,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodeDataSend(DataSendFrame{DestNodePubKey: pubB, Ciphertext: minWG})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeDataSend(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.DestNodePubKey != pubB || !bytes.Equal(got.Ciphertext, minWG) {
					t.Fatal("DataSend min mismatch")
				}
			},
		},
		{
			name:  "DATA_SEND_max",
			phase: PhaseActive,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodeDataSend(DataSendFrame{DestNodePubKey: pubB, Ciphertext: maxWG})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeDataSend(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.DestNodePubKey != pubB || !bytes.Equal(got.Ciphertext, maxWG) {
					t.Fatal("DataSend max mismatch")
				}
			},
		},
		{
			name:  "DATA_RECV_min",
			phase: PhaseActive,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodeDataRecv(DataRecvFrame{SrcNodePubKey: pubA, Ciphertext: minWG})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeDataRecv(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.SrcNodePubKey != pubA || !bytes.Equal(got.Ciphertext, minWG) {
					t.Fatal("DataRecv min mismatch")
				}
			},
		},
		{
			name:  "DATA_RECV_max",
			phase: PhaseActive,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodeDataRecv(DataRecvFrame{SrcNodePubKey: pubA, Ciphertext: maxWG})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeDataRecv(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.SrcNodePubKey != pubA || !bytes.Equal(got.Ciphertext, maxWG) {
					t.Fatal("DataRecv max mismatch")
				}
			},
		},
		{
			name:  "PING_A2R",
			phase: PhaseActive,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodePing(PingFrame{Opaque: opaque})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePing(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.Opaque != opaque {
					t.Fatal("Ping mismatch")
				}
			},
		},
		{
			name:  "PING_R2A",
			phase: PhaseActive,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodePing(PingFrame{Opaque: opaque})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePing(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.Opaque != opaque {
					t.Fatal("Ping mismatch")
				}
			},
		},
		{
			name:  "PONG_A2R",
			phase: PhaseActive,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodePong(PongFrame{Opaque: opaque})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePong(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.Opaque != opaque {
					t.Fatal("Pong mismatch")
				}
			},
		},
		{
			name:  "PONG_R2A",
			phase: PhaseActive,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodePong(PongFrame{Opaque: opaque})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodePong(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.Opaque != opaque {
					t.Fatal("Pong mismatch")
				}
			},
		},
		{
			name:  "CLOSE_WaitHello",
			phase: PhaseWaitHello,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodeClose(CloseFrame{Reason: CloseReasonUnsupportedVersion})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeClose(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.Reason != CloseReasonUnsupportedVersion {
					t.Fatalf("unexpected Close reason: %d", got.Reason)
				}
			},
		},
		{
			name:  "CLOSE_WaitAuth",
			phase: PhaseWaitAuth,
			dir:   DirectionAgentToRelay,
			build: func() (Frame, error) {
				return EncodeClose(CloseFrame{Reason: CloseReasonAuthFailed})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeClose(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.Reason != CloseReasonAuthFailed {
					t.Fatalf("unexpected Close reason: %d", got.Reason)
				}
			},
		},
		{
			name:  "CLOSE_Active",
			phase: PhaseActive,
			dir:   DirectionRelayToAgent,
			build: func() (Frame, error) {
				return EncodeClose(CloseFrame{Reason: CloseReasonRevoked})
			},
			check: func(t *testing.T, p []byte) {
				got, err := DecodeClose(p)
				if err != nil {
					t.Fatal(err)
				}
				if got.Reason != CloseReasonRevoked {
					t.Fatalf("unexpected Close reason: %d", got.Reason)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := tc.build()
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			var w sliceRecordWriter
			if err := WriteFrameAs(&w, tc.dir, f); err != nil {
				t.Fatalf("WriteFrameAs: %v", err)
			}
			if len(w.writes) != 1 {
				t.Fatalf("expected 1 Write call, got %d", len(w.writes))
			}
			wire := w.writes[0]
			if len(wire) != RelayFrameHeaderBytes+len(f.Payload) {
				t.Fatalf("wire len=%d, want %d", len(wire), RelayFrameHeaderBytes+len(f.Payload))
			}
			if wire[0] != RelayFrameVersion || FrameType(wire[1]) != f.Type {
				t.Fatalf("bad header: %x", wire[:4])
			}
			if int(binary.BigEndian.Uint16(wire[2:4])) != len(f.Payload) {
				t.Fatalf("header length mismatch: got %d want %d", binary.BigEndian.Uint16(wire[2:4]), len(f.Payload))
			}

			// Full read via ReadFrame.
			got, err := ReadFrame(bytes.NewReader(wire), tc.phase)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			if got.Version != f.Version || got.Type != f.Type || !bytes.Equal(got.Payload, f.Payload) {
				t.Fatal("ReadFrame round-trip mismatch")
			}
			tc.check(t, got.Payload)

			// One-byte-at-a-time read via ReadFrameFrom.
			gotOne, err := ReadFrameFrom(&oneByteReader{data: wire}, tc.phase, tc.dir)
			if err != nil {
				t.Fatalf("ReadFrameFrom(1-byte): %v", err)
			}
			if gotOne.Version != f.Version || gotOne.Type != f.Type || !bytes.Equal(gotOne.Payload, f.Payload) {
				t.Fatal("1-byte ReadFrameFrom round-trip mismatch")
			}
			tc.check(t, gotOne.Payload)
		})
	}
}

func TestRelayFrame_ShortReadsAndEOF(t *testing.T) {
	ping, err := EncodePing(PingFrame{Opaque: [RelayPingOpaqueSize]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	if err != nil {
		t.Fatal(err)
	}
	wire := mustWriteFrameBytes(t, ping)

	// Clean EOF before header returns io.EOF.
	_, err = ReadFrame(bytes.NewReader(nil), PhaseActive)
	if err != io.EOF {
		t.Fatalf("empty reader err=%v, want io.EOF", err)
	}

	// Truncated at every byte boundary 1..len(wire)-1 returns ErrFrameTruncated.
	for cut := 1; cut < len(wire); cut++ {
		r := &countingErrReader{data: wire[:cut], err: io.EOF}
		_, err := ReadFrame(r, PhaseActive)
		assertNoErrorData(t, err, ErrFrameTruncated)
	}

	// Underlying arbitrary read error is scrubbed to ErrFrameRead (AB-21).
	secretErr := errors.New("secret-canary-network-detail")
	_, err = ReadFrame(&countingErrReader{data: wire[:2], err: secretErr}, PhaseActive)
	assertNoErrorData(t, err, ErrFrameRead)
	if strings.Contains(err.Error(), "secret-canary") {
		t.Fatalf("leaked underlying error: %v", err)
	}

	// Write failure and short write are scrubbed to fixed sentinels.
	err = WriteFrame(&sliceRecordWriter{err: secretErr}, ping)
	assertNoErrorData(t, err, ErrFrameWrite)
	err = WriteFrame(&sliceRecordWriter{short: 1}, ping)
	assertNoErrorData(t, err, ErrFrameShortWrite)

	// Nil reader / writer fail closed.
	_, err = ReadFrame(nil, PhaseActive)
	assertNoErrorData(t, err, ErrFrameRead)
	err = WriteFrame(nil, ping)
	assertNoErrorData(t, err, ErrFrameWrite)
}

func TestRelayFrame_PreAllocLengthAndPhaseGates(t *testing.T) {
	boundsCases := []struct {
		name   string
		typ    FrameType
		phase  Phase
		dir    Direction
		minLen int
		maxLen int
	}{
		{"CLIENT_HELLO", FrameTypeClientHello, PhaseWaitHello, DirectionAgentToRelay, FrameClientHelloBytes, FrameClientHelloBytes},
		{"SERVER_HELLO", FrameTypeServerHello, PhaseWaitHello, DirectionRelayToAgent, FrameServerHelloBytes, FrameServerHelloBytes},
		{"CLIENT_AUTH", FrameTypeClientAuth, PhaseWaitAuth, DirectionAgentToRelay, MinFrameClientAuthBytes, MaxFrameClientAuthBytes},
		{"SERVER_AUTH_OK", FrameTypeServerAuthOK, PhaseWaitAuth, DirectionRelayToAgent, FrameServerAuthOKBytes, FrameServerAuthOKBytes},
		{"PAIR_ADMIT", FrameTypePairAdmit, PhaseActive, DirectionAgentToRelay, MinFramePairAdmitBytes, MaxFramePairAdmitBytes},
		{"PAIR_ADMITTED", FrameTypePairAdmitted, PhaseActive, DirectionRelayToAgent, FramePairAdmittedBytes, FramePairAdmittedBytes},
		{"PAIR_CLOSED", FrameTypePairClosed, PhaseActive, DirectionRelayToAgent, FramePairClosedBytes, FramePairClosedBytes},
		{"DATA_SEND", FrameTypeDataSend, PhaseActive, DirectionAgentToRelay, MinFrameDataBytes, MaxFrameDataBytes},
		{"DATA_RECV", FrameTypeDataRecv, PhaseActive, DirectionRelayToAgent, MinFrameDataBytes, MaxFrameDataBytes},
		{"PING", FrameTypePing, PhaseActive, DirectionAgentToRelay, FramePingBytes, FramePingBytes},
		{"PONG", FrameTypePong, PhaseActive, DirectionRelayToAgent, FramePongBytes, FramePongBytes},
		{"CLOSE", FrameTypeClose, PhaseActive, DirectionAgentToRelay, FrameCloseBytes, FrameCloseBytes},
	}

	for _, tc := range boundsCases {
		t.Run(tc.name+"_bounds", func(t *testing.T) {
			for _, badLen := range []int{tc.minLen - 1, tc.maxLen + 1} {
				if badLen < 0 || badLen > 0xFFFF {
					continue
				}
				hdr := []byte{RelayFrameVersion, byte(tc.typ), 0, 0}
				binary.BigEndian.PutUint16(hdr[2:4], uint16(badLen))
				// Attach extra bytes so if ReadFrame tried to read the body we'd see reads > 1.
				r := &countingErrReader{data: hdr, err: io.ErrUnexpectedEOF}
				_, err := ReadFrameFrom(r, tc.phase, tc.dir)
				assertNoErrorData(t, err, ErrFrameInvalidLength)
				if r.reads != 1 {
					t.Fatalf("len=%d: ReadFrameFrom issued %d reads, want 1 (header only)", badLen, r.reads)
				}

				// WriteFrame must also refuse out-of-bounds payloads.
				err = WriteFrame(&sliceRecordWriter{}, Frame{
					Version: RelayFrameVersion,
					Type:    tc.typ,
					Payload: make([]byte, badLen),
				})
				assertNoErrorData(t, err, ErrFrameInvalidLength)
			}
		})
	}

	// Huge declared length (0xFFFF) allocates nothing and reads header only.
	hugeHdr := []byte{RelayFrameVersion, byte(FrameTypeDataSend), 0xFF, 0xFF}
	var br bytes.Reader
	allocs := testing.AllocsPerRun(100, func() {
		br.Reset(hugeHdr)
		_, err := ReadFrameFrom(&br, PhaseActive, DirectionAgentToRelay)
		if err != ErrFrameInvalidLength {
			t.Fatalf("unexpected err: %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("huge declared length allocated %.2f times, want 0", allocs)
	}

	// Length just above MaxFramePayloadBytes also allocates nothing.
	overCapHdr := []byte{RelayFrameVersion, byte(FrameTypeDataSend), 0, 0}
	binary.BigEndian.PutUint16(overCapHdr[2:4], MaxFramePayloadBytes+1)
	allocsOver := testing.AllocsPerRun(100, func() {
		br.Reset(overCapHdr)
		_, err := ReadFrame(&br, PhaseActive)
		if err != ErrFrameInvalidLength {
			t.Fatalf("unexpected err: %v", err)
		}
	})
	if allocsOver != 0 {
		t.Fatalf("over-cap declared length allocated %.2f times, want 0", allocsOver)
	}

	// Unknown version.
	for _, badVer := range []uint8{0x00, 0x02, 0xFF} {
		hdr := []byte{badVer, byte(FrameTypePing), 0, FramePingBytes}
		_, err := ReadFrame(bytes.NewReader(hdr), PhaseActive)
		assertNoErrorData(t, err, ErrFrameUnsupportedVersion)
		err = WriteFrame(&sliceRecordWriter{}, Frame{Version: badVer, Type: FrameTypePing, Payload: make([]byte, FramePingBytes)})
		assertNoErrorData(t, err, ErrFrameUnsupportedVersion)
	}

	// Unknown type.
	for _, badType := range []uint8{0x00, 0x0D, 0x7F, 0xFF} {
		hdr := []byte{RelayFrameVersion, badType, 0, 0}
		_, err := ReadFrame(bytes.NewReader(hdr), PhaseActive)
		assertNoErrorData(t, err, ErrFrameUnknownType)
		err = WriteFrame(&sliceRecordWriter{}, Frame{Version: RelayFrameVersion, Type: FrameType(badType)})
		assertNoErrorData(t, err, ErrFrameUnknownType)
	}

	// Wrong phase.
	phaseRejects := []struct {
		typ   FrameType
		phase Phase
		len   int
	}{
		{FrameTypeClientHello, PhaseWaitAuth, FrameClientHelloBytes},
		{FrameTypeClientHello, PhaseActive, FrameClientHelloBytes},
		{FrameTypeServerHello, PhaseWaitAuth, FrameServerHelloBytes},
		{FrameTypeServerHello, PhaseActive, FrameServerHelloBytes},
		{FrameTypeClientAuth, PhaseWaitHello, MinFrameClientAuthBytes},
		{FrameTypeClientAuth, PhaseActive, MinFrameClientAuthBytes},
		{FrameTypeServerAuthOK, PhaseWaitHello, FrameServerAuthOKBytes},
		{FrameTypeServerAuthOK, PhaseActive, FrameServerAuthOKBytes},
		{FrameTypePairAdmit, PhaseWaitHello, MinFramePairAdmitBytes},
		{FrameTypePairAdmit, PhaseWaitAuth, MinFramePairAdmitBytes},
		{FrameTypePairAdmitted, PhaseWaitHello, FramePairAdmittedBytes},
		{FrameTypePairAdmitted, PhaseWaitAuth, FramePairAdmittedBytes},
		{FrameTypePairClosed, PhaseWaitHello, FramePairClosedBytes},
		{FrameTypePairClosed, PhaseWaitAuth, FramePairClosedBytes},
		{FrameTypeDataSend, PhaseWaitHello, MinFrameDataBytes},
		{FrameTypeDataSend, PhaseWaitAuth, MinFrameDataBytes},
		{FrameTypeDataRecv, PhaseWaitHello, MinFrameDataBytes},
		{FrameTypeDataRecv, PhaseWaitAuth, MinFrameDataBytes},
		{FrameTypePing, PhaseWaitHello, FramePingBytes},
		{FrameTypePing, PhaseWaitAuth, FramePingBytes},
		{FrameTypePong, PhaseWaitHello, FramePongBytes},
		{FrameTypePong, PhaseWaitAuth, FramePongBytes},
		// Unknown connection phase rejected even for CLOSE.
		{FrameTypeClose, Phase(0), FrameCloseBytes},
		{FrameTypeClose, Phase(99), FrameCloseBytes},
	}
	for _, tc := range phaseRejects {
		hdr := []byte{RelayFrameVersion, byte(tc.typ), 0, 0}
		binary.BigEndian.PutUint16(hdr[2:4], uint16(tc.len))
		_, err := ReadFrame(bytes.NewReader(hdr), tc.phase)
		assertNoErrorData(t, err, ErrFrameWrongPhase)
	}

	// Wrong direction: relay refuses R->A frames; agent refuses A->R frames.
	dirRejects := []struct {
		typ   FrameType
		phase Phase
		dir   Direction
		len   int
	}{
		// Relay receiving R->A only frames:
		{FrameTypeServerHello, PhaseWaitHello, DirectionAgentToRelay, FrameServerHelloBytes},
		{FrameTypeServerAuthOK, PhaseWaitAuth, DirectionAgentToRelay, FrameServerAuthOKBytes},
		{FrameTypePairAdmitted, PhaseActive, DirectionAgentToRelay, FramePairAdmittedBytes},
		{FrameTypePairClosed, PhaseActive, DirectionAgentToRelay, FramePairClosedBytes},
		{FrameTypeDataRecv, PhaseActive, DirectionAgentToRelay, MinFrameDataBytes},
		// Agent receiving A->R only frames:
		{FrameTypeClientHello, PhaseWaitHello, DirectionRelayToAgent, FrameClientHelloBytes},
		{FrameTypeClientAuth, PhaseWaitAuth, DirectionRelayToAgent, MinFrameClientAuthBytes},
		{FrameTypePairAdmit, PhaseActive, DirectionRelayToAgent, MinFramePairAdmitBytes},
		{FrameTypeDataSend, PhaseActive, DirectionRelayToAgent, MinFrameDataBytes},
		// Invalid direction value:
		{FrameTypeClose, PhaseActive, Direction(0), FrameCloseBytes},
		{FrameTypeClose, PhaseActive, Direction(9), FrameCloseBytes},
	}
	for _, tc := range dirRejects {
		hdr := []byte{RelayFrameVersion, byte(tc.typ), 0, 0}
		binary.BigEndian.PutUint16(hdr[2:4], uint16(tc.len))
		_, err := ReadFrameFrom(bytes.NewReader(hdr), tc.phase, tc.dir)
		assertNoErrorData(t, err, ErrFrameWrongDirection)
		err = WriteFrameAs(&sliceRecordWriter{}, tc.dir, Frame{
			Version: RelayFrameVersion,
			Type:    tc.typ,
			Payload: make([]byte, tc.len),
		})
		assertNoErrorData(t, err, ErrFrameWrongDirection)
	}
}

func TestRelayFrame_TypedTrailingBytesAndSemantics(t *testing.T) {
	// Token length field mismatch inside CLIENT_AUTH / PAIR_ADMIT.
	tok := makeFrameToken(relaytoken.MinWireBytes, 0xCC)
	var sig [SignatureSize]byte
	caFrame, err := EncodeClientAuth(ClientAuthFrame{TokenWire: tok, ProofSig: sig})
	if err != nil {
		t.Fatal(err)
	}
	badCA := bytes.Clone(caFrame.Payload)
	binary.BigEndian.PutUint16(badCA[:2], uint16(relaytoken.MinWireBytes-1))
	if _, err := DecodeClientAuth(badCA); err != ErrFrameInvalidLength {
		t.Fatalf("CLIENT_AUTH token_len mismatch err=%v, want ErrFrameInvalidLength", err)
	}
	if _, err := DecodeClientAuth(append(bytes.Clone(caFrame.Payload), 0)); err != ErrFrameInvalidLength {
		t.Fatalf("CLIENT_AUTH trailing byte err=%v, want ErrFrameInvalidLength", err)
	}
	if _, err := EncodeClientAuth(ClientAuthFrame{TokenWire: makeFrameToken(relaytoken.MinWireBytes-1, 1)}); err != ErrFrameInvalidLength {
		t.Fatalf("EncodeClientAuth short token should fail")
	}
	if _, err := EncodeClientAuth(ClientAuthFrame{TokenWire: makeFrameToken(relaytoken.MaxWireBytes+1, 1)}); err != ErrFrameInvalidLength {
		t.Fatalf("EncodeClientAuth long token should fail")
	}

	paFrame, err := EncodePairAdmit(PairAdmitFrame{TokenWire: tok})
	if err != nil {
		t.Fatal(err)
	}
	badPA := bytes.Clone(paFrame.Payload)
	binary.BigEndian.PutUint16(badPA[:2], uint16(relaytoken.MinWireBytes+1))
	if _, err := DecodePairAdmit(badPA); err != ErrFrameInvalidLength {
		t.Fatalf("PAIR_ADMIT token_len mismatch err=%v, want ErrFrameInvalidLength", err)
	}
	if _, err := DecodePairAdmit(append(bytes.Clone(paFrame.Payload), 0)); err != ErrFrameInvalidLength {
		t.Fatalf("PAIR_ADMIT trailing byte err=%v, want ErrFrameInvalidLength", err)
	}

	// Packet length bounds on typed DATA_SEND / DATA_RECV helpers.
	if _, err := EncodeDataSend(DataSendFrame{Ciphertext: make([]byte, MinRelayPacketBytes-1)}); err != ErrFrameInvalidLength {
		t.Fatalf("EncodeDataSend short err=%v", err)
	}
	if _, err := EncodeDataSend(DataSendFrame{Ciphertext: make([]byte, MaxRelayPacketBytes+1)}); err != ErrFrameInvalidLength {
		t.Fatalf("EncodeDataSend long err=%v", err)
	}
	if _, err := DecodeDataSend(make([]byte, MinFrameDataBytes-1)); err != ErrFrameInvalidLength {
		t.Fatalf("DecodeDataSend short err=%v", err)
	}
	if _, err := DecodeDataSend(make([]byte, MaxFrameDataBytes+1)); err != ErrFrameInvalidLength {
		t.Fatalf("DecodeDataSend long err=%v", err)
	}
	if _, err := EncodeDataRecv(DataRecvFrame{Ciphertext: make([]byte, MinRelayPacketBytes-1)}); err != ErrFrameInvalidLength {
		t.Fatalf("EncodeDataRecv short err=%v", err)
	}
	if _, err := EncodeDataRecv(DataRecvFrame{Ciphertext: make([]byte, MaxRelayPacketBytes+1)}); err != ErrFrameInvalidLength {
		t.Fatalf("EncodeDataRecv long err=%v", err)
	}
	if _, err := DecodeDataRecv(make([]byte, MinFrameDataBytes-1)); err != ErrFrameInvalidLength {
		t.Fatalf("DecodeDataRecv short err=%v", err)
	}
	if _, err := DecodeDataRecv(make([]byte, MaxFrameDataBytes+1)); err != ErrFrameInvalidLength {
		t.Fatalf("DecodeDataRecv long err=%v", err)
	}

	// Trailing bytes on fixed-size frames.
	shFrame, err := EncodeServerHello(ServerHelloFrame{
		SelectedMajor: 1,
		SelectedMinor: 0,
		RelayID:       frameTestRelayID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeServerHello(append(bytes.Clone(shFrame.Payload), 0)); err != ErrFrameInvalidLength {
		t.Fatalf("SERVER_HELLO trailing byte err=%v", err)
	}
	badUUID := bytes.Clone(shFrame.Payload)
	badUUID[len(badUUID)-1] = 'G'
	if _, err := DecodeServerHello(badUUID); err != ErrFrameInvalidPayload {
		t.Fatalf("SERVER_HELLO bad relay_id err=%v, want ErrFrameInvalidPayload", err)
	}
	badSelVer := bytes.Clone(shFrame.Payload)
	badSelVer[0] = 2
	if _, err := DecodeServerHello(badSelVer); err != ErrFrameUnsupportedVersion {
		t.Fatalf("SERVER_HELLO bad version err=%v, want ErrFrameUnsupportedVersion", err)
	}

	// Invalid CLOSE and PAIR_CLOSED reason codes.
	if _, err := EncodeClose(CloseFrame{Reason: CloseReason(0x0A)}); err != ErrFrameInvalidPayload {
		t.Fatalf("EncodeClose invalid reason err=%v", err)
	}
	if _, err := DecodeClose([]byte{0x0A}); err != ErrFrameInvalidPayload {
		t.Fatalf("DecodeClose invalid reason err=%v", err)
	}
	if _, err := EncodePairClosed(PairClosedFrame{Reason: PairClosedReason(0x00)}); err != ErrFrameInvalidPayload {
		t.Fatalf("EncodePairClosed 0x00 err=%v", err)
	}
	if _, err := EncodePairClosed(PairClosedFrame{Reason: PairClosedReason(0x06)}); err != ErrFrameInvalidPayload {
		t.Fatalf("EncodePairClosed 0x06 err=%v", err)
	}

	// Non-positive session_max_unix_s rejected.
	if _, err := EncodeServerAuthOK(ServerAuthOKFrame{SessionMaxUnix: 0}); err != ErrFrameInvalidPayload {
		t.Fatalf("EncodeServerAuthOK zero timestamp err=%v", err)
	}
	if _, err := EncodePairAdmitted(PairAdmittedFrame{SessionMaxUnix: -1}); err != ErrFrameInvalidPayload {
		t.Fatalf("EncodePairAdmitted negative timestamp err=%v", err)
	}

	// NegotiateRelayVersion checks (section 13.3).
	maj, min, err := NegotiateRelayVersion(ClientHelloFrame{MinMajor: 1, MaxMajor: 1, MinMinor: 0, MaxMinor: 0})
	if err != nil || maj != 1 || min != 0 {
		t.Fatalf("NegotiateRelayVersion(1.0..1.0) = %d.%d, %v", maj, min, err)
	}
	maj, min, err = NegotiateRelayVersion(ClientHelloFrame{MinMajor: 1, MaxMajor: 2, MinMinor: 0, MaxMinor: 3})
	if err != nil || maj != 1 || min != 0 {
		t.Fatalf("NegotiateRelayVersion(1.0..2.3) = %d.%d, %v", maj, min, err)
	}
	for _, bad := range []ClientHelloFrame{
		{MinMajor: 0, MaxMajor: 1, MinMinor: 0, MaxMinor: 0},
		{MinMajor: 2, MaxMajor: 1, MinMinor: 0, MaxMinor: 0},
		{MinMajor: 1, MaxMajor: 1, MinMinor: 2, MaxMinor: 1},
		{MinMajor: 2, MaxMajor: 2, MinMinor: 0, MaxMinor: 0},
		{MinMajor: 1, MaxMajor: 1, MinMinor: 1, MaxMinor: 2},
	} {
		if _, _, err := NegotiateRelayVersion(bad); err != ErrFrameUnsupportedVersion {
			t.Fatalf("NegotiateRelayVersion(%+v) err=%v, want ErrFrameUnsupportedVersion", bad, err)
		}
	}

	// Redaction check (AB-21).
	canary := "token-canary-never-log"
	caRed := ClientAuthFrame{TokenWire: []byte(canary)}
	for _, s := range []string{
		fmt.Sprint(caRed),
		fmt.Sprintf("%#v", caRed),
		slog.AnyValue(caRed).String(),
	} {
		if strings.Contains(s, canary) {
			t.Fatalf("ClientAuthFrame leaked canary: %q", s)
		}
	}
}
