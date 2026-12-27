package controlproto

import (
	"bytes"
	"encoding/binary"
	"fmt"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	// ChallengeTranscriptDomain is the exact 38-byte ADR-048/ADR-054 domain prefix.
	ChallengeTranscriptDomain = "zedhub.control.v1/machine-challenge/v1"

	// MaxTranscriptContextIDBytes is the initial ADR-054 upper bound for network/node IDs in raw transcripts.
	MaxTranscriptContextIDBytes = 255

	// MaxChallengeTranscriptBytes is the derived raw ADR-054 transcript maximum (150 + 255 + 4 + 255 + 255).
	MaxChallengeTranscriptBytes = 919

	// MaxCanonicalChallengeTranscriptBytes is the ADR-054/ADR-062 maximum with 36-byte UUIDs (150 + 255 + 76).
	MaxCanonicalChallengeTranscriptBytes = 481

	transcriptFixedPrefixBytes = len(ChallengeTranscriptDomain) + NonceSize + AttemptIDSize + Ed25519PublicKeySize + BootEpochSize
	transcriptFixedTotalBytes  = transcriptFixedPrefixBytes + 2 + 2 + 12 // 150
)

// ChallengeTranscriptParams defines all fields bound by the ADR-048 / ADR-054
// fixed binary machine-key challenge transcript.
type ChallengeTranscriptParams struct {
	Nonce         [NonceSize]byte
	AttemptID     [AttemptIDSize]byte
	MachinePubKey [Ed25519PublicKeySize]byte
	BootEpoch     [BootEpochSize]byte
	ControllerID  string
	NetworkID     string
	NodeID        string
	Operation     controlv1.MachineChallengeOperation
	SelectedMajor uint32
	SelectedMinor uint32
}

// BuildChallengeTranscript encodes the canonical ADR-054 transcript while
// enforcing ADR-062 36-char lowercase UUIDs and ADR-083 P1 version 1.0.
func BuildChallengeTranscript(p ChallengeTranscriptParams) ([]byte, error) {
	return BuildChallengeTranscriptForVersion(p, SupportedProtocolMinor)
}

// BuildChallengeTranscriptForVersion encodes the canonical ADR-054 transcript
// enforcing canonical UUIDs and the selected minor version (ADR-167, ADR-202).
func BuildChallengeTranscriptForVersion(p ChallengeTranscriptParams, minor uint32) ([]byte, error) {
	if err := validateMinor(minor); err != nil {
		return nil, err
	}
	if err := validateChallengeTranscriptParams(p, true, minor); err != nil {
		return nil, err
	}
	return encodeChallengeTranscript(p), nil
}

// BuildChallengeTranscriptRaw encodes the ADR-054 transcript using the raw
// opaque UTF-8 ID bounds (1..255 bytes), preserving synthetic golden vectors.
func BuildChallengeTranscriptRaw(p ChallengeTranscriptParams) ([]byte, error) {
	if err := validateChallengeTranscriptParams(p, false, 0); err != nil {
		return nil, err
	}
	return encodeChallengeTranscript(p), nil
}

// ParseChallengeTranscript decodes and validates an ADR-054 transcript under
// ADR-062 canonical UUID and ADR-083 P1 version 1.0 constraints.
func ParseChallengeTranscript(raw []byte) (ChallengeTranscriptParams, error) {
	return ParseChallengeTranscriptForVersion(raw, SupportedProtocolMinor)
}

// ParseChallengeTranscriptForVersion decodes and validates an ADR-054 transcript
// under canonical UUID constraints and the selected minor version (ADR-167, ADR-202).
func ParseChallengeTranscriptForVersion(raw []byte, minor uint32) (ChallengeTranscriptParams, error) {
	if err := validateMinor(minor); err != nil {
		return ChallengeTranscriptParams{}, err
	}
	p, err := parseChallengeTranscript(raw, true, minor)
	if err != nil {
		return ChallengeTranscriptParams{}, err
	}
	return p, nil
}

// ParseChallengeTranscriptRaw decodes and validates an ADR-054 transcript under
// raw opaque UTF-8 ID bounds (1..255 bytes).
func ParseChallengeTranscriptRaw(raw []byte) (ChallengeTranscriptParams, error) {
	p, err := parseChallengeTranscript(raw, false, 0)
	if err != nil {
		return ChallengeTranscriptParams{}, err
	}
	return p, nil
}

func validateChallengeTranscriptParams(p ChallengeTranscriptParams, strictP1 bool, expectedMinor uint32) error {
	if err := ValidateOpaqueID(p.ControllerID, 1, MaxControllerIDBytes); err != nil {
		return err
	}
	if strictP1 {
		if err := ValidateCanonicalUUID(p.NetworkID); err != nil {
			return err
		}
		if p.SelectedMajor != SupportedProtocolMajor || p.SelectedMinor != expectedMinor {
			return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
		}
	} else {
		if err := ValidateOpaqueID(p.NetworkID, 1, MaxTranscriptContextIDBytes); err != nil {
			return err
		}
		if p.SelectedMajor == 0 {
			return fmt.Errorf("%w: zero major version prohibited", ErrUnsupportedVersion)
		}
	}

	switch p.Operation {
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE:
		if strictP1 {
			if err := ValidateCanonicalUUID(p.NodeID); err != nil {
				return err
			}
		} else {
			if err := ValidateOpaqueID(p.NodeID, 1, MaxTranscriptContextIDBytes); err != nil {
				return err
			}
		}
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL:
		if p.NodeID != "" {
			return fmt.Errorf("%w: node_id must be empty for ENROLL", ErrInvalidField)
		}
	default:
		return fmt.Errorf("%w: invalid challenge operation", ErrInvalidField)
	}
	return nil
}

func encodeChallengeTranscript(p ChallengeTranscriptParams) []byte {
	cLen := len(p.ControllerID)
	nLen := len(p.NetworkID)
	dLen := len(p.NodeID)
	kLen := 4 + nLen + dLen
	total := transcriptFixedTotalBytes + cLen + kLen

	out := make([]byte, 0, total)
	out = append(out, ChallengeTranscriptDomain...)
	out = append(out, p.Nonce[:]...)
	out = append(out, p.AttemptID[:]...)
	out = append(out, p.MachinePubKey[:]...)
	out = append(out, p.BootEpoch[:]...)
	// Lengths are validated <= 255 before reaching encodeChallengeTranscript.
	out = binary.BigEndian.AppendUint16(out, uint16(cLen)) // #nosec G115 -- validated 1..255
	out = append(out, p.ControllerID...)
	out = binary.BigEndian.AppendUint16(out, uint16(kLen)) // #nosec G115 -- validated <= 514
	out = binary.BigEndian.AppendUint16(out, uint16(nLen)) // #nosec G115 -- validated 1..255
	out = append(out, p.NetworkID...)
	out = binary.BigEndian.AppendUint16(out, uint16(dLen)) // #nosec G115 -- validated 0..255
	out = append(out, p.NodeID...)
	out = binary.BigEndian.AppendUint32(out, uint32(p.Operation)) // #nosec G115 -- validated enum 1 or 2
	out = binary.BigEndian.AppendUint32(out, p.SelectedMajor)
	out = binary.BigEndian.AppendUint32(out, p.SelectedMinor)
	return out
}

func parseChallengeTranscript(raw []byte, strictP1 bool, expectedMinor uint32) (ChallengeTranscriptParams, error) {
	maxLen := MaxChallengeTranscriptBytes
	if strictP1 {
		maxLen = MaxCanonicalChallengeTranscriptBytes
	}
	if len(raw) > maxLen {
		return ChallengeTranscriptParams{}, ErrMessageTooLarge
	}
	// Minimum transcript has C>=1, N>=1, D>=0 -> K>=5 -> total >= 156 bytes.
	if len(raw) < transcriptFixedTotalBytes+6 {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: truncated challenge transcript", ErrMalformedMessage)
	}
	if !bytes.Equal(raw[:len(ChallengeTranscriptDomain)], []byte(ChallengeTranscriptDomain)) {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid challenge transcript domain", ErrInvalidField)
	}

	var p ChallengeTranscriptParams
	off := len(ChallengeTranscriptDomain)
	copy(p.Nonce[:], raw[off:off+NonceSize])
	off += NonceSize
	copy(p.AttemptID[:], raw[off:off+AttemptIDSize])
	off += AttemptIDSize
	copy(p.MachinePubKey[:], raw[off:off+Ed25519PublicKeySize])
	off += Ed25519PublicKeySize
	copy(p.BootEpoch[:], raw[off:off+BootEpochSize])
	off += BootEpochSize

	cLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if cLen < 1 || cLen > MaxControllerIDBytes || off+cLen+2+12 > len(raw) {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid controller_id length", ErrInvalidField)
	}
	p.ControllerID = string(raw[off : off+cLen])
	off += cLen

	kLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if kLen < 5 || off+kLen+12 != len(raw) {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid context length or trailing bytes", ErrMalformedMessage)
	}
	ctxBytes := raw[off : off+kLen]
	off += kLen

	nLen := int(binary.BigEndian.Uint16(ctxBytes[0:2]))
	if nLen < 1 || nLen > MaxTranscriptContextIDBytes || 4+nLen > len(ctxBytes) {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid network_id length", ErrInvalidField)
	}
	p.NetworkID = string(ctxBytes[2 : 2+nLen])
	dLen := int(binary.BigEndian.Uint16(ctxBytes[2+nLen : 4+nLen]))
	if dLen > MaxTranscriptContextIDBytes || 4+nLen+dLen != kLen {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: inconsistent context nested lengths", ErrMalformedMessage)
	}
	p.NodeID = string(ctxBytes[4+nLen:])

	opRaw := binary.BigEndian.Uint32(raw[off : off+4])
	off += 4
	if opRaw != uint32(controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE) &&
		opRaw != uint32(controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL) {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid challenge operation", ErrInvalidField)
	}
	p.Operation = controlv1.MachineChallengeOperation(opRaw)
	p.SelectedMajor = binary.BigEndian.Uint32(raw[off : off+4])
	off += 4
	p.SelectedMinor = binary.BigEndian.Uint32(raw[off : off+4])

	if err := validateChallengeTranscriptParams(p, strictP1, expectedMinor); err != nil {
		return ChallengeTranscriptParams{}, err
	}
	return p, nil
}
