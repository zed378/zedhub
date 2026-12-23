package relayproto

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	// RelayALPN is the mandatory TLS 1.3 ALPN for relay forwarding (SC-P205-02, P2-05 section 13.3).
	RelayALPN = "zedhub-relay/1"
	// RelayEKMLabel is the TLS 1.3 exporter label for node proof binding (SC-P205-03, P2-05 section 13.3).
	RelayEKMLabel = "EXPORTER-zedhub-relay-v1"
	// RelayEKMSize is the exported keying material width in bytes (P2-05 section 13.3).
	RelayEKMSize = 32

	// RelayFrameVersion is the only supported binary relay frame version (P2-05 section 13.2).
	RelayFrameVersion uint8 = 0x01
	// RelayFrameHeaderBytes is the fixed big-endian header width: version(1) || type(1) || length(2).
	RelayFrameHeaderBytes = 4

	// Supported relay forwarding protocol version (P2-05 section 13.3: 1.0 only).
	RelaySupportedMajor uint8 = 1
	RelaySupportedMinor uint8 = 0

	// Frame payload and WireGuard ciphertext limits (initial values, ADR-179, SC-P205-11, P2-05 sections 13.2 and 13.7).
	MaxFramePayloadBytes = 2048
	MaxFrameWireBytes    = RelayFrameHeaderBytes + MaxFramePayloadBytes
	MinRelayPacketBytes  = 32
	MaxRelayPacketBytes  = 1500

	// Fixed field widths inside relay frames (P2-05 section 13.2).
	RelayNodePubKeySize         = controlproto.WireGuardPublicKeySize
	RelayServerNonceSize        = 32
	RelayPingOpaqueSize         = 8
	RelayTokenLengthPrefixBytes = 2

	// Per-frame payload size bounds. Token-carrying frames derive their bounds
	// strictly from relaytoken.MinWireBytes and relaytoken.MaxWireBytes (ADR-176).
	FrameClientHelloBytes   = 4
	FrameServerHelloBytes   = 1 + 1 + RelayServerNonceSize + CanonicalUUIDLength
	MinFrameClientAuthBytes = RelayTokenLengthPrefixBytes + relaytoken.MinWireBytes + SignatureSize
	MaxFrameClientAuthBytes = RelayTokenLengthPrefixBytes + relaytoken.MaxWireBytes + SignatureSize
	FrameServerAuthOKBytes  = RelayNodePubKeySize + 8
	MinFramePairAdmitBytes  = RelayTokenLengthPrefixBytes + relaytoken.MinWireBytes
	MaxFramePairAdmitBytes  = RelayTokenLengthPrefixBytes + relaytoken.MaxWireBytes
	FramePairAdmittedBytes  = RelayNodePubKeySize + 8
	FramePairClosedBytes    = RelayNodePubKeySize + 1
	MinFrameDataBytes       = RelayNodePubKeySize + MinRelayPacketBytes
	MaxFrameDataBytes       = RelayNodePubKeySize + MaxRelayPacketBytes
	FramePingBytes          = RelayPingOpaqueSize
	FramePongBytes          = RelayPingOpaqueSize
	FrameCloseBytes         = 1
)

// Compile-time guarantees that all frame maximums stay within MaxFramePayloadBytes.
var (
	_ [MaxFramePayloadBytes - MaxFrameClientAuthBytes]byte
	_ [MaxFramePayloadBytes - MaxFramePairAdmitBytes]byte
	_ [MaxFramePayloadBytes - MaxFrameDataBytes]byte
	_ [MaxFrameClientAuthBytes - MinFrameClientAuthBytes]byte
	_ [MaxFramePairAdmitBytes - MinFramePairAdmitBytes]byte
	_ [relaytoken.MaxWireBytes - relaytoken.MinWireBytes]byte
	_ [ed25519.SignatureSize - SignatureSize]byte
)

// FrameType identifies a relay forwarding wire frame (P2-05 section 13.2).
type FrameType uint8

const (
	FrameTypeClientHello  FrameType = 0x01
	FrameTypeServerHello  FrameType = 0x02
	FrameTypeClientAuth   FrameType = 0x03
	FrameTypeServerAuthOK FrameType = 0x04
	FrameTypePairAdmit    FrameType = 0x05
	FrameTypePairAdmitted FrameType = 0x06
	FrameTypePairClosed   FrameType = 0x07
	FrameTypeDataSend     FrameType = 0x08
	FrameTypeDataRecv     FrameType = 0x09
	FrameTypePing         FrameType = 0x0A
	FrameTypePong         FrameType = 0x0B
	FrameTypeClose        FrameType = 0x0C
)

// Phase identifies the relay connection state governing allowed frame types (P2-05 sections 5.1 and 13.2).
type Phase uint8

const (
	PhaseWaitHello Phase = 1
	PhaseWaitAuth  Phase = 2
	PhaseActive    Phase = 3
)

// Direction identifies the sender-to-receiver direction of a relay frame (P2-05 section 13.2).
type Direction uint8

const (
	DirectionAgentToRelay Direction = 1
	DirectionRelayToAgent Direction = 2
)

// CloseReason encodes the reason byte in a CLOSE frame (P2-05 section 13.2).
type CloseReason uint8

const (
	CloseReasonNormal             CloseReason = 0x00
	CloseReasonProtocolError      CloseReason = 0x01
	CloseReasonUnsupportedVersion CloseReason = 0x02
	CloseReasonAuthFailed         CloseReason = 0x03
	CloseReasonStateStale         CloseReason = 0x04
	CloseReasonRateLimited        CloseReason = 0x05
	CloseReasonReplaced           CloseReason = 0x06
	CloseReasonShutdown           CloseReason = 0x07
	CloseReasonTimeout            CloseReason = 0x08
	CloseReasonRevoked            CloseReason = 0x09
)

// PairClosedReason encodes the reason byte in a PAIR_CLOSED frame (P2-05 section 13.2).
type PairClosedReason uint8

const (
	PairClosedReasonRefused        PairClosedReason = 0x01
	PairClosedReasonExpired        PairClosedReason = 0x02
	PairClosedReasonRevoked        PairClosedReason = 0x03
	PairClosedReasonKeyCompromised PairClosedReason = 0x04
	PairClosedReasonPairLimit      PairClosedReason = 0x05
)

const redactedFrameText = "[REDACTED]"

var (
	// Fixed sentinel errors for relay frame parsing and I/O (AB-04, AB-21).
	// None of them ever carry input bytes, lengths, IDs, or wrapped raw errors.
	ErrFrameUnsupportedVersion = errors.New("relayproto: unsupported relay frame version")
	ErrFrameUnknownType        = errors.New("relayproto: unknown relay frame type")
	ErrFrameWrongPhase         = errors.New("relayproto: relay frame not allowed in phase")
	ErrFrameWrongDirection     = errors.New("relayproto: relay frame not allowed in direction")
	ErrFrameInvalidLength      = errors.New("relayproto: invalid relay frame length")
	ErrFrameTruncated          = errors.New("relayproto: truncated relay frame")
	ErrFrameRead               = errors.New("relayproto: relay frame read failed")
	ErrFrameWrite              = errors.New("relayproto: relay frame write failed")
	ErrFrameShortWrite         = errors.New("relayproto: short relay frame write")
	ErrFrameInvalidPayload     = errors.New("relayproto: invalid relay frame payload")
)

type frameSpec struct {
	phaseMask uint8
	dirMask   uint8
	minLen    int
	maxLen    int
}

const (
	phaseBitWaitHello uint8 = 1 << (PhaseWaitHello - 1)
	phaseBitWaitAuth  uint8 = 1 << (PhaseWaitAuth - 1)
	phaseBitActive    uint8 = 1 << (PhaseActive - 1)
	phaseBitAny       uint8 = phaseBitWaitHello | phaseBitWaitAuth | phaseBitActive

	dirBitA2R  uint8 = 1 << (DirectionAgentToRelay - 1)
	dirBitR2A  uint8 = 1 << (DirectionRelayToAgent - 1)
	dirBitBoth uint8 = dirBitA2R | dirBitR2A
)

var frameSpecs = [FrameTypeClose + 1]frameSpec{
	FrameTypeClientHello:  {phaseMask: phaseBitWaitHello, dirMask: dirBitA2R, minLen: FrameClientHelloBytes, maxLen: FrameClientHelloBytes},
	FrameTypeServerHello:  {phaseMask: phaseBitWaitHello, dirMask: dirBitR2A, minLen: FrameServerHelloBytes, maxLen: FrameServerHelloBytes},
	FrameTypeClientAuth:   {phaseMask: phaseBitWaitAuth, dirMask: dirBitA2R, minLen: MinFrameClientAuthBytes, maxLen: MaxFrameClientAuthBytes},
	FrameTypeServerAuthOK: {phaseMask: phaseBitWaitAuth, dirMask: dirBitR2A, minLen: FrameServerAuthOKBytes, maxLen: FrameServerAuthOKBytes},
	FrameTypePairAdmit:    {phaseMask: phaseBitActive, dirMask: dirBitA2R, minLen: MinFramePairAdmitBytes, maxLen: MaxFramePairAdmitBytes},
	FrameTypePairAdmitted: {phaseMask: phaseBitActive, dirMask: dirBitR2A, minLen: FramePairAdmittedBytes, maxLen: FramePairAdmittedBytes},
	FrameTypePairClosed:   {phaseMask: phaseBitActive, dirMask: dirBitR2A, minLen: FramePairClosedBytes, maxLen: FramePairClosedBytes},
	FrameTypeDataSend:     {phaseMask: phaseBitActive, dirMask: dirBitA2R, minLen: MinFrameDataBytes, maxLen: MaxFrameDataBytes},
	FrameTypeDataRecv:     {phaseMask: phaseBitActive, dirMask: dirBitR2A, minLen: MinFrameDataBytes, maxLen: MaxFrameDataBytes},
	FrameTypePing:         {phaseMask: phaseBitActive, dirMask: dirBitBoth, minLen: FramePingBytes, maxLen: FramePingBytes},
	FrameTypePong:         {phaseMask: phaseBitActive, dirMask: dirBitBoth, minLen: FramePongBytes, maxLen: FramePongBytes},
	FrameTypeClose:        {phaseMask: phaseBitAny, dirMask: dirBitBoth, minLen: FrameCloseBytes, maxLen: FrameCloseBytes},
}

func lookupFrameSpec(t FrameType) (frameSpec, bool) {
	if t < FrameTypeClientHello || t > FrameTypeClose {
		return frameSpec{}, false
	}
	return frameSpecs[t], true
}

func validPhase(p Phase) bool {
	return p == PhaseWaitHello || p == PhaseWaitAuth || p == PhaseActive
}

func phaseBit(p Phase) uint8 {
	if !validPhase(p) {
		return 0
	}
	return 1 << (p - 1)
}

func dirBit(d Direction) uint8 {
	switch d {
	case DirectionAgentToRelay:
		return dirBitA2R
	case DirectionRelayToAgent:
		return dirBitR2A
	default:
		return 0
	}
}

func validCloseReason(r CloseReason) bool {
	return r <= CloseReasonRevoked
}

func validPairClosedReason(r PairClosedReason) bool {
	return r >= PairClosedReasonRefused && r <= PairClosedReasonPairLimit
}

// Frame is a single versioned binary relay frame (P2-05 section 13.2).
// Formatting and slog output redact the payload so tokens and ciphertext never leak (AB-21).
type Frame struct {
	Version uint8
	Type    FrameType
	Payload []byte
}

func (Frame) String() string             { return redactedFrameText }
func (Frame) GoString() string           { return redactedFrameText }
func (Frame) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redactedFrameText) }
func (Frame) LogValue() slog.Value       { return slog.StringValue(redactedFrameText) }

// ReadFrame reads one relay frame from r, validating version, type, phase, and
// declared payload length before allocating or reading the body (Hard rule 9, AB-04).
// Clean EOF before the first header byte returns io.EOF; all other failures return
// fixed sentinel errors containing no input or underlying error data (AB-21).
func ReadFrame(r io.Reader, phase Phase) (Frame, error) {
	return readFrame(r, phase, 0, false)
}

// ReadFrameFrom reads one relay frame from r with strict direction enforcement
// in addition to all ReadFrame checks (P2-05 section 13.2). A relay passes
// DirectionAgentToRelay; an agent passes DirectionRelayToAgent.
func ReadFrameFrom(r io.Reader, phase Phase, dir Direction) (Frame, error) {
	return readFrame(r, phase, dir, true)
}

var frameHeaderPool = sync.Pool{
	New: func() any { return new([RelayFrameHeaderBytes]byte) },
}

func readFrame(r io.Reader, phase Phase, dir Direction, checkDir bool) (Frame, error) {
	if r == nil {
		return Frame{}, ErrFrameRead
	}
	if !validPhase(phase) {
		return Frame{}, ErrFrameWrongPhase
	}

	// Pool the 4-byte header buffer so rejecting invalid or oversized headers
	// allocates zero bytes on the heap (Hard rule 9, AB-04, AB-05).
	hdr := frameHeaderPool.Get().(*[RelayFrameHeaderBytes]byte)
	defer func() {
		clear(hdr[:])
		frameHeaderPool.Put(hdr)
	}()
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if err == io.EOF {
			return Frame{}, io.EOF
		}
		if err == io.ErrUnexpectedEOF {
			return Frame{}, ErrFrameTruncated
		}
		return Frame{}, ErrFrameRead
	}

	version := hdr[0]
	if version != RelayFrameVersion {
		return Frame{}, ErrFrameUnsupportedVersion
	}
	frameType := FrameType(hdr[1])
	spec, ok := lookupFrameSpec(frameType)
	if !ok {
		return Frame{}, ErrFrameUnknownType
	}
	if checkDir {
		db := dirBit(dir)
		if db == 0 || spec.dirMask&db == 0 {
			return Frame{}, ErrFrameWrongDirection
		}
	}
	if spec.phaseMask&phaseBit(phase) == 0 {
		return Frame{}, ErrFrameWrongPhase
	}

	length := int(binary.BigEndian.Uint16(hdr[2:4]))
	if length > MaxFramePayloadBytes || length < spec.minLen || length > spec.maxLen {
		return Frame{}, ErrFrameInvalidLength
	}

	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return Frame{}, ErrFrameTruncated
		}
		return Frame{}, ErrFrameRead
	}
	return Frame{
		Version: version,
		Type:    frameType,
		Payload: payload,
	}, nil
}

// WriteFrame validates f and writes header plus payload in a single Write call.
func WriteFrame(w io.Writer, f Frame) error {
	return writeFrame(w, f, 0, false)
}

// WriteFrameAs validates f including its allowed direction and writes header
// plus payload in a single Write call.
func WriteFrameAs(w io.Writer, dir Direction, f Frame) error {
	return writeFrame(w, f, dir, true)
}

func writeFrame(w io.Writer, f Frame, dir Direction, checkDir bool) error {
	if w == nil {
		return ErrFrameWrite
	}
	if f.Version != RelayFrameVersion {
		return ErrFrameUnsupportedVersion
	}
	spec, ok := lookupFrameSpec(f.Type)
	if !ok {
		return ErrFrameUnknownType
	}
	if checkDir {
		db := dirBit(dir)
		if db == 0 || spec.dirMask&db == 0 {
			return ErrFrameWrongDirection
		}
	}
	length := len(f.Payload)
	if length > MaxFramePayloadBytes || length < spec.minLen || length > spec.maxLen {
		return ErrFrameInvalidLength
	}

	buf := make([]byte, RelayFrameHeaderBytes+length)
	buf[0] = f.Version
	buf[1] = byte(f.Type)
	binary.BigEndian.PutUint16(buf[2:4], uint16(length)) // #nosec G115 -- validated <= MaxFramePayloadBytes
	copy(buf[RelayFrameHeaderBytes:], f.Payload)

	n, err := w.Write(buf)
	if err != nil {
		return ErrFrameWrite
	}
	if n != len(buf) {
		return ErrFrameShortWrite
	}
	return nil
}

// ClientHelloFrame carries the agent's offered relay protocol version range (type 0x01).
type ClientHelloFrame struct {
	MinMajor uint8
	MaxMajor uint8
	MinMinor uint8
	MaxMinor uint8
}

// EncodeClientHello encodes a CLIENT_HELLO frame (exact 4 bytes).
func EncodeClientHello(h ClientHelloFrame) (Frame, error) {
	payload := []byte{h.MinMajor, h.MaxMajor, h.MinMinor, h.MaxMinor}
	return Frame{Version: RelayFrameVersion, Type: FrameTypeClientHello, Payload: payload}, nil
}

// DecodeClientHello decodes an exact 4-byte CLIENT_HELLO body with no trailing bytes.
func DecodeClientHello(payload []byte) (ClientHelloFrame, error) {
	if len(payload) != FrameClientHelloBytes {
		return ClientHelloFrame{}, ErrFrameInvalidLength
	}
	return ClientHelloFrame{
		MinMajor: payload[0],
		MaxMajor: payload[1],
		MinMinor: payload[2],
		MaxMinor: payload[3],
	}, nil
}

// NegotiateRelayVersion selects the highest common minor version with 1.0 and
// rejects zero major, inverted ranges, or disjoint ranges (P2-05 section 13.3).
func NegotiateRelayVersion(h ClientHelloFrame) (uint8, uint8, error) {
	if h.MinMajor == 0 || h.MaxMajor == 0 || h.MinMajor > h.MaxMajor || h.MinMinor > h.MaxMinor {
		return 0, 0, ErrFrameUnsupportedVersion
	}
	if h.MinMajor > RelaySupportedMajor || h.MaxMajor < RelaySupportedMajor {
		return 0, 0, ErrFrameUnsupportedVersion
	}
	lowMinor := max(h.MinMinor, RelaySupportedMinor)
	highMinor := min(h.MaxMinor, RelaySupportedMinor)
	if lowMinor > highMinor {
		return 0, 0, ErrFrameUnsupportedVersion
	}
	return RelaySupportedMajor, highMinor, nil
}

// ServerHelloFrame carries the relay's selected version, fresh nonce, and UUID (type 0x02).
type ServerHelloFrame struct {
	SelectedMajor uint8
	SelectedMinor uint8
	ServerNonce   [RelayServerNonceSize]byte
	RelayID       string
}

// EncodeServerHello encodes a SERVER_HELLO frame (exact 70 bytes).
func EncodeServerHello(s ServerHelloFrame) (Frame, error) {
	if s.SelectedMajor != RelaySupportedMajor || s.SelectedMinor != RelaySupportedMinor {
		return Frame{}, ErrFrameUnsupportedVersion
	}
	if err := controlproto.ValidateCanonicalUUID(s.RelayID); err != nil {
		return Frame{}, ErrFrameInvalidPayload
	}
	payload := make([]byte, FrameServerHelloBytes)
	payload[0] = s.SelectedMajor
	payload[1] = s.SelectedMinor
	copy(payload[2:2+RelayServerNonceSize], s.ServerNonce[:])
	copy(payload[2+RelayServerNonceSize:], s.RelayID)
	return Frame{Version: RelayFrameVersion, Type: FrameTypeServerHello, Payload: payload}, nil
}

// DecodeServerHello decodes an exact 70-byte SERVER_HELLO body with no trailing bytes.
func DecodeServerHello(payload []byte) (ServerHelloFrame, error) {
	if len(payload) != FrameServerHelloBytes {
		return ServerHelloFrame{}, ErrFrameInvalidLength
	}
	selMajor := payload[0]
	selMinor := payload[1]
	if selMajor != RelaySupportedMajor || selMinor != RelaySupportedMinor {
		return ServerHelloFrame{}, ErrFrameUnsupportedVersion
	}
	relayID := string(payload[2+RelayServerNonceSize:])
	if err := controlproto.ValidateCanonicalUUID(relayID); err != nil {
		return ServerHelloFrame{}, ErrFrameInvalidPayload
	}
	var nonce [RelayServerNonceSize]byte
	copy(nonce[:], payload[2:2+RelayServerNonceSize])
	return ServerHelloFrame{
		SelectedMajor: selMajor,
		SelectedMinor: selMinor,
		ServerNonce:   nonce,
		RelayID:       relayID,
	}, nil
}

// ClientAuthFrame carries a relay admission token and TLS-bound proof signature (type 0x03).
type ClientAuthFrame struct {
	TokenWire []byte
	ProofSig  [SignatureSize]byte
}

func (ClientAuthFrame) String() string             { return redactedFrameText }
func (ClientAuthFrame) GoString() string           { return redactedFrameText }
func (ClientAuthFrame) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redactedFrameText) }
func (ClientAuthFrame) LogValue() slog.Value       { return slog.StringValue(redactedFrameText) }

// EncodeClientAuth encodes a CLIENT_AUTH frame bounded by relaytoken wire sizes.
func EncodeClientAuth(a ClientAuthFrame) (Frame, error) {
	tLen := len(a.TokenWire)
	if tLen < relaytoken.MinWireBytes || tLen > relaytoken.MaxWireBytes {
		return Frame{}, ErrFrameInvalidLength
	}
	payload := make([]byte, RelayTokenLengthPrefixBytes+tLen+SignatureSize)
	binary.BigEndian.PutUint16(payload[:RelayTokenLengthPrefixBytes], uint16(tLen)) // #nosec G115 -- validated <= relaytoken.MaxWireBytes
	copy(payload[RelayTokenLengthPrefixBytes:RelayTokenLengthPrefixBytes+tLen], a.TokenWire)
	copy(payload[RelayTokenLengthPrefixBytes+tLen:], a.ProofSig[:])
	return Frame{Version: RelayFrameVersion, Type: FrameTypeClientAuth, Payload: payload}, nil
}

// DecodeClientAuth decodes a CLIENT_AUTH body verifying exact token length and no trailing bytes.
func DecodeClientAuth(payload []byte) (ClientAuthFrame, error) {
	if len(payload) < MinFrameClientAuthBytes || len(payload) > MaxFrameClientAuthBytes {
		return ClientAuthFrame{}, ErrFrameInvalidLength
	}
	tLen := int(binary.BigEndian.Uint16(payload[:RelayTokenLengthPrefixBytes]))
	if tLen < relaytoken.MinWireBytes || tLen > relaytoken.MaxWireBytes {
		return ClientAuthFrame{}, ErrFrameInvalidLength
	}
	if RelayTokenLengthPrefixBytes+tLen+SignatureSize != len(payload) {
		return ClientAuthFrame{}, ErrFrameInvalidLength
	}
	tok := make([]byte, tLen)
	copy(tok, payload[RelayTokenLengthPrefixBytes:RelayTokenLengthPrefixBytes+tLen])
	var sig [SignatureSize]byte
	copy(sig[:], payload[RelayTokenLengthPrefixBytes+tLen:])
	return ClientAuthFrame{TokenWire: tok, ProofSig: sig}, nil
}

// ServerAuthOKFrame acknowledges initial connection authentication and pair admission (type 0x04).
type ServerAuthOKFrame struct {
	DestNodePubKey [RelayNodePubKeySize]byte
	SessionMaxUnix int64
}

// EncodeServerAuthOK encodes a SERVER_AUTH_OK frame (exact 40 bytes).
func EncodeServerAuthOK(s ServerAuthOKFrame) (Frame, error) {
	if s.SessionMaxUnix <= 0 {
		return Frame{}, ErrFrameInvalidPayload
	}
	return Frame{
		Version: RelayFrameVersion,
		Type:    FrameTypeServerAuthOK,
		Payload: encodePairAckPayload(s.DestNodePubKey, s.SessionMaxUnix),
	}, nil
}

// DecodeServerAuthOK decodes an exact 40-byte SERVER_AUTH_OK body with no trailing bytes.
func DecodeServerAuthOK(payload []byte) (ServerAuthOKFrame, error) {
	pub, ts, err := decodePairAckPayload(payload)
	if err != nil {
		return ServerAuthOKFrame{}, err
	}
	return ServerAuthOKFrame{DestNodePubKey: pub, SessionMaxUnix: ts}, nil
}

// PairAdmitFrame carries a directed pair admission token on an active connection (type 0x05).
type PairAdmitFrame struct {
	TokenWire []byte
}

func (PairAdmitFrame) String() string             { return redactedFrameText }
func (PairAdmitFrame) GoString() string           { return redactedFrameText }
func (PairAdmitFrame) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redactedFrameText) }
func (PairAdmitFrame) LogValue() slog.Value       { return slog.StringValue(redactedFrameText) }

// EncodePairAdmit encodes a PAIR_ADMIT frame bounded by relaytoken wire sizes.
func EncodePairAdmit(p PairAdmitFrame) (Frame, error) {
	tLen := len(p.TokenWire)
	if tLen < relaytoken.MinWireBytes || tLen > relaytoken.MaxWireBytes {
		return Frame{}, ErrFrameInvalidLength
	}
	payload := make([]byte, RelayTokenLengthPrefixBytes+tLen)
	binary.BigEndian.PutUint16(payload[:RelayTokenLengthPrefixBytes], uint16(tLen)) // #nosec G115 -- validated <= relaytoken.MaxWireBytes
	copy(payload[RelayTokenLengthPrefixBytes:], p.TokenWire)
	return Frame{Version: RelayFrameVersion, Type: FrameTypePairAdmit, Payload: payload}, nil
}

// DecodePairAdmit decodes a PAIR_ADMIT body verifying exact token length and no trailing bytes.
func DecodePairAdmit(payload []byte) (PairAdmitFrame, error) {
	if len(payload) < MinFramePairAdmitBytes || len(payload) > MaxFramePairAdmitBytes {
		return PairAdmitFrame{}, ErrFrameInvalidLength
	}
	tLen := int(binary.BigEndian.Uint16(payload[:RelayTokenLengthPrefixBytes]))
	if tLen < relaytoken.MinWireBytes || tLen > relaytoken.MaxWireBytes {
		return PairAdmitFrame{}, ErrFrameInvalidLength
	}
	if RelayTokenLengthPrefixBytes+tLen != len(payload) {
		return PairAdmitFrame{}, ErrFrameInvalidLength
	}
	tok := make([]byte, tLen)
	copy(tok, payload[RelayTokenLengthPrefixBytes:])
	return PairAdmitFrame{TokenWire: tok}, nil
}

// PairAdmittedFrame acknowledges a PAIR_ADMIT or renewal (type 0x06).
type PairAdmittedFrame struct {
	DestNodePubKey [RelayNodePubKeySize]byte
	SessionMaxUnix int64
}

// EncodePairAdmitted encodes a PAIR_ADMITTED frame (exact 40 bytes).
func EncodePairAdmitted(p PairAdmittedFrame) (Frame, error) {
	if p.SessionMaxUnix <= 0 {
		return Frame{}, ErrFrameInvalidPayload
	}
	return Frame{
		Version: RelayFrameVersion,
		Type:    FrameTypePairAdmitted,
		Payload: encodePairAckPayload(p.DestNodePubKey, p.SessionMaxUnix),
	}, nil
}

// DecodePairAdmitted decodes an exact 40-byte PAIR_ADMITTED body with no trailing bytes.
func DecodePairAdmitted(payload []byte) (PairAdmittedFrame, error) {
	pub, ts, err := decodePairAckPayload(payload)
	if err != nil {
		return PairAdmittedFrame{}, err
	}
	return PairAdmittedFrame{DestNodePubKey: pub, SessionMaxUnix: ts}, nil
}

func encodePairAckPayload(pub [RelayNodePubKeySize]byte, sessionMaxUnix int64) []byte {
	payload := make([]byte, FrameServerAuthOKBytes)
	copy(payload[:RelayNodePubKeySize], pub[:])
	binary.BigEndian.PutUint64(payload[RelayNodePubKeySize:], uint64(sessionMaxUnix)) // #nosec G115 -- two's complement i64be per spec
	return payload
}

func decodePairAckPayload(payload []byte) ([RelayNodePubKeySize]byte, int64, error) {
	if len(payload) != FrameServerAuthOKBytes {
		return [RelayNodePubKeySize]byte{}, 0, ErrFrameInvalidLength
	}
	var pub [RelayNodePubKeySize]byte
	copy(pub[:], payload[:RelayNodePubKeySize])
	ts := int64(binary.BigEndian.Uint64(payload[RelayNodePubKeySize:])) // #nosec G115 -- two's complement i64be per spec
	if ts <= 0 {
		return [RelayNodePubKeySize]byte{}, 0, ErrFrameInvalidPayload
	}
	return pub, ts, nil
}

// PairClosedFrame notifies an agent that a directed pair was refused or closed (type 0x07).
type PairClosedFrame struct {
	DestNodePubKey [RelayNodePubKeySize]byte
	Reason         PairClosedReason
}

// EncodePairClosed encodes a PAIR_CLOSED frame (exact 33 bytes).
func EncodePairClosed(p PairClosedFrame) (Frame, error) {
	if !validPairClosedReason(p.Reason) {
		return Frame{}, ErrFrameInvalidPayload
	}
	payload := make([]byte, FramePairClosedBytes)
	copy(payload[:RelayNodePubKeySize], p.DestNodePubKey[:])
	payload[RelayNodePubKeySize] = byte(p.Reason)
	return Frame{Version: RelayFrameVersion, Type: FrameTypePairClosed, Payload: payload}, nil
}

// DecodePairClosed decodes an exact 33-byte PAIR_CLOSED body with no trailing bytes.
func DecodePairClosed(payload []byte) (PairClosedFrame, error) {
	if len(payload) != FramePairClosedBytes {
		return PairClosedFrame{}, ErrFrameInvalidLength
	}
	reason := PairClosedReason(payload[RelayNodePubKeySize])
	if !validPairClosedReason(reason) {
		return PairClosedFrame{}, ErrFrameInvalidPayload
	}
	var pub [RelayNodePubKeySize]byte
	copy(pub[:], payload[:RelayNodePubKeySize])
	return PairClosedFrame{DestNodePubKey: pub, Reason: reason}, nil
}

// DataSendFrame carries encrypted WireGuard ciphertext from agent to relay (type 0x08).
type DataSendFrame struct {
	DestNodePubKey [RelayNodePubKeySize]byte
	Ciphertext     []byte
}

func (DataSendFrame) String() string             { return redactedFrameText }
func (DataSendFrame) GoString() string           { return redactedFrameText }
func (DataSendFrame) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redactedFrameText) }
func (DataSendFrame) LogValue() slog.Value       { return slog.StringValue(redactedFrameText) }

// EncodeDataSend encodes a DATA_SEND frame enforcing MinRelayPacketBytes..MaxRelayPacketBytes.
func EncodeDataSend(d DataSendFrame) (Frame, error) {
	payload, err := encodeDataPayload(d.DestNodePubKey, d.Ciphertext)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Version: RelayFrameVersion, Type: FrameTypeDataSend, Payload: payload}, nil
}

// DecodeDataSend decodes a DATA_SEND body enforcing packet bounds and copying ciphertext.
func DecodeDataSend(payload []byte) (DataSendFrame, error) {
	pub, ct, err := decodeDataPayload(payload)
	if err != nil {
		return DataSendFrame{}, err
	}
	return DataSendFrame{DestNodePubKey: pub, Ciphertext: ct}, nil
}

// DataRecvFrame carries encrypted WireGuard ciphertext from relay to agent (type 0x09).
type DataRecvFrame struct {
	SrcNodePubKey [RelayNodePubKeySize]byte
	Ciphertext    []byte
}

func (DataRecvFrame) String() string             { return redactedFrameText }
func (DataRecvFrame) GoString() string           { return redactedFrameText }
func (DataRecvFrame) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redactedFrameText) }
func (DataRecvFrame) LogValue() slog.Value       { return slog.StringValue(redactedFrameText) }

// EncodeDataRecv encodes a DATA_RECV frame enforcing MinRelayPacketBytes..MaxRelayPacketBytes.
func EncodeDataRecv(d DataRecvFrame) (Frame, error) {
	payload, err := encodeDataPayload(d.SrcNodePubKey, d.Ciphertext)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Version: RelayFrameVersion, Type: FrameTypeDataRecv, Payload: payload}, nil
}

// DecodeDataRecv decodes a DATA_RECV body enforcing packet bounds and copying ciphertext.
func DecodeDataRecv(payload []byte) (DataRecvFrame, error) {
	pub, ct, err := decodeDataPayload(payload)
	if err != nil {
		return DataRecvFrame{}, err
	}
	return DataRecvFrame{SrcNodePubKey: pub, Ciphertext: ct}, nil
}

func encodeDataPayload(pub [RelayNodePubKeySize]byte, ct []byte) ([]byte, error) {
	if len(ct) < MinRelayPacketBytes || len(ct) > MaxRelayPacketBytes {
		return nil, ErrFrameInvalidLength
	}
	payload := make([]byte, RelayNodePubKeySize+len(ct))
	copy(payload[:RelayNodePubKeySize], pub[:])
	copy(payload[RelayNodePubKeySize:], ct)
	return payload, nil
}

func decodeDataPayload(payload []byte) ([RelayNodePubKeySize]byte, []byte, error) {
	if len(payload) < MinFrameDataBytes || len(payload) > MaxFrameDataBytes {
		return [RelayNodePubKeySize]byte{}, nil, ErrFrameInvalidLength
	}
	var pub [RelayNodePubKeySize]byte
	copy(pub[:], payload[:RelayNodePubKeySize])
	ct := make([]byte, len(payload)-RelayNodePubKeySize)
	copy(ct, payload[RelayNodePubKeySize:])
	return pub, ct, nil
}

// PingFrame carries an 8-byte opaque keepalive probe (type 0x0A).
type PingFrame struct {
	Opaque [RelayPingOpaqueSize]byte
}

// EncodePing encodes a PING frame (exact 8 bytes).
func EncodePing(p PingFrame) (Frame, error) {
	payload := make([]byte, FramePingBytes)
	copy(payload, p.Opaque[:])
	return Frame{Version: RelayFrameVersion, Type: FrameTypePing, Payload: payload}, nil
}

// DecodePing decodes an exact 8-byte PING body with no trailing bytes.
func DecodePing(payload []byte) (PingFrame, error) {
	if len(payload) != FramePingBytes {
		return PingFrame{}, ErrFrameInvalidLength
	}
	var opaque [RelayPingOpaqueSize]byte
	copy(opaque[:], payload)
	return PingFrame{Opaque: opaque}, nil
}

// PongFrame echoes an 8-byte opaque keepalive probe (type 0x0B).
type PongFrame struct {
	Opaque [RelayPingOpaqueSize]byte
}

// EncodePong encodes a PONG frame (exact 8 bytes).
func EncodePong(p PongFrame) (Frame, error) {
	payload := make([]byte, FramePongBytes)
	copy(payload, p.Opaque[:])
	return Frame{Version: RelayFrameVersion, Type: FrameTypePong, Payload: payload}, nil
}

// DecodePong decodes an exact 8-byte PONG body with no trailing bytes.
func DecodePong(payload []byte) (PongFrame, error) {
	if len(payload) != FramePongBytes {
		return PongFrame{}, ErrFrameInvalidLength
	}
	var opaque [RelayPingOpaqueSize]byte
	copy(opaque[:], payload)
	return PongFrame{Opaque: opaque}, nil
}

// CloseFrame terminates a relay connection with a fixed reason code (type 0x0C).
type CloseFrame struct {
	Reason CloseReason
}

// EncodeClose encodes a CLOSE frame (exact 1 byte).
func EncodeClose(c CloseFrame) (Frame, error) {
	if !validCloseReason(c.Reason) {
		return Frame{}, ErrFrameInvalidPayload
	}
	return Frame{
		Version: RelayFrameVersion,
		Type:    FrameTypeClose,
		Payload: []byte{byte(c.Reason)},
	}, nil
}

// DecodeClose decodes an exact 1-byte CLOSE body with no trailing bytes.
func DecodeClose(payload []byte) (CloseFrame, error) {
	if len(payload) != FrameCloseBytes {
		return CloseFrame{}, ErrFrameInvalidLength
	}
	reason := CloseReason(payload[0])
	if !validCloseReason(reason) {
		return CloseFrame{}, ErrFrameInvalidPayload
	}
	return CloseFrame{Reason: reason}, nil
}
