// Package state implements the ADR-089 versioned protected installation state
// record (format_version = 2) with HMAC-SHA-256 integrity verification (ADR-058)
// and nondecreasing policy revision floor tracking (ADR-057).
package state

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
)

const (
	// FormatVersion is the ADR-089 record format version (raised from v1).
	FormatVersion uint16 = 2

	// FixedRecordBytes is the sum of all fixed-width header, state, and MAC fields.
	FixedRecordBytes = 354

	// MaxControllerOriginBytes bounds controller_origin_len (initial value).
	MaxControllerOriginBytes = 2048

	// MaxRecordBytes is the maximum valid v2 record length including MAC.
	MaxRecordBytes = FixedRecordBytes + MaxControllerOriginBytes

	// HMACKeySize is the 32-byte key length required by ADR-058.
	HMACKeySize = 32

	macDomain = "zedhub.agent/install-state/v2\x00"
)

var recordMagic = [8]byte{0x5a, 0x48, 0x4e, 0x4d, 0x41, 0x50, 0x00, 0x00}

var (
	// ErrUnsupportedPlatform reports that protected state storage is only implemented on Linux in P1.
	ErrUnsupportedPlatform = errors.New("agent state storage is unsupported on this operating system")
	// ErrCorruptRecord reports a malformed, truncated, oversized, or invariant-violating state record.
	ErrCorruptRecord = errors.New("corrupt installation state record")
	// ErrInvalidMAC reports HMAC-SHA-256 verification failure.
	ErrInvalidMAC = errors.New("installation state MAC verification failed")
	// ErrUnsupportedVersion reports a version other than FormatVersion (2).
	ErrUnsupportedVersion = errors.New("unsupported installation state format version")
	// ErrIdentityMismatch reports a record belonging to another node, network, key, or controller.
	ErrIdentityMismatch = errors.New("installation state identity mismatch")
	// ErrMissingStateRecord reports missing persisted state on an already-enrolled node (ADR-057/089).
	ErrMissingStateRecord = errors.New("missing installation state record for enrolled identity")
	// ErrKeyCorruptOrMissing reports a missing or invalid HMAC key while a state record exists.
	ErrKeyCorruptOrMissing = errors.New("missing or invalid installation state HMAC key")
	// ErrRevisionRollback reports an attempt to replace a record with a lower floor.
	ErrRevisionRollback = errors.New("installation state revision floor rollback")
)

// HMACKey holds the 32-byte node-local ADR-058 HMAC key behind two pointer
// levels so fmt reflection and structured logging cannot expose key bytes (AB-21).
type HMACKey struct {
	secret **[HMACKeySize]byte
}

// GenerateHMACKey draws a 32-byte HMAC key from crypto/rand.Reader.
func GenerateHMACKey() (HMACKey, error) {
	buf := new([HMACKeySize]byte)
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		clear(buf[:])
		return HMACKey{}, errors.New("generate installation state HMAC key")
	}
	return HMACKey{secret: &buf}, nil
}

// NewHMACKey wraps an existing 32-byte key slice in a redacted HMACKey.
func NewHMACKey(raw []byte) (HMACKey, error) {
	if len(raw) != HMACKeySize {
		return HMACKey{}, ErrKeyCorruptOrMissing
	}
	buf := new([HMACKeySize]byte)
	copy(buf[:], raw)
	return HMACKey{secret: &buf}, nil
}

func (k HMACKey) bytes() ([HMACKeySize]byte, bool) {
	if k.secret == nil || *k.secret == nil {
		return [HMACKeySize]byte{}, false
	}
	return **k.secret, true
}

// String redacts the HMAC key (AB-21).
func (HMACKey) String() string { return diag.Redacted }

// GoString redacts the HMAC key (AB-21).
func (HMACKey) GoString() string { return diag.Redacted }

// Format redacts the HMAC key across all fmt verbs (AB-21).
func (HMACKey) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText redacts the HMAC key from text serialization (AB-21).
func (HMACKey) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts the HMAC key from slog output (AB-21).
func (HMACKey) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// ExpectedBinding identifies the locally verified node identity and controller
// origin that any persisted state record must match (ADR-058).
type ExpectedBinding struct {
	NetworkID        string
	RecipientNodeID  string
	MachinePublicKey [32]byte
	NodePublicKey    [32]byte
	ControllerOrigin string
}

// CandidateMeta identifies a pending or committed installation snapshot/delta.
type CandidateMeta struct {
	PolicyRevision uint64
	HistoryEpoch   uint64
	Seq            uint64
	EnvelopeDigest [32]byte
	AuthDigest     [32]byte
}

// Record holds the decoded ADR-089 v2 protected installation metadata.
type Record struct {
	BootID                 [16]byte
	NetworkID              string
	RecipientNodeID        string
	MachinePublicKey       [32]byte
	NodePublicKey          [32]byte
	LastObservedWallUnixNs int64
	RevisionFloor          uint64
	Pending                bool
	PendingCandidate       CandidateMeta
	HasCommitted           bool
	CommittedInstall       CandidateMeta
	ControllerOrigin       string
}

// ParseUUIDBytes converts a canonical 36-char lowercase RFC 9562 UUID into 16 raw bytes.
func ParseUUIDBytes(s string) ([16]byte, error) {
	var out [16]byte
	if err := controlproto.ValidateCanonicalUUID(s); err != nil {
		return out, err
	}
	compact := s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	if _, err := hex.Decode(out[:], []byte(compact)); err != nil {
		return [16]byte{}, err
	}
	return out, nil
}

// FormatUUIDBytes formats 16 raw UUID bytes as a canonical 36-char lowercase string.
func FormatUUIDBytes(b [16]byte) string {
	var dst [36]byte
	hex.Encode(dst[0:8], b[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], b[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], b[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], b[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], b[10:16])
	return string(dst[:])
}

// ParseBootID parses /proc/sys/kernel/random/boot_id text into 16 raw bytes.
func ParseBootID(raw string) ([16]byte, error) {
	trimmed := strings.TrimSpace(raw)
	return ParseUUIDBytes(trimmed)
}

func validateOrigin(origin string) error {
	if len(origin) == 0 || len(origin) > MaxControllerOriginBytes {
		return fmt.Errorf("%w: controller_origin length out of bounds", ErrCorruptRecord)
	}
	if !utf8.ValidString(origin) {
		return fmt.Errorf("%w: controller_origin invalid UTF-8", ErrCorruptRecord)
	}
	for _, r := range origin {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: controller_origin contains control character", ErrCorruptRecord)
		}
	}
	return nil
}

func validateRecordInvariants(rec *Record) ([16]byte, [16]byte, error) {
	var netUUID, nodeUUID [16]byte
	var err error
	if rec == nil {
		return netUUID, nodeUUID, ErrCorruptRecord
	}
	netUUID, err = ParseUUIDBytes(rec.NetworkID)
	if err != nil {
		return netUUID, nodeUUID, fmt.Errorf("%w: network_id", ErrCorruptRecord)
	}
	nodeUUID, err = ParseUUIDBytes(rec.RecipientNodeID)
	if err != nil {
		return netUUID, nodeUUID, fmt.Errorf("%w: recipient_node_id", ErrCorruptRecord)
	}
	if rec.MachinePublicKey == ([32]byte{}) || rec.NodePublicKey == ([32]byte{}) {
		return netUUID, nodeUUID, fmt.Errorf("%w: zero identity public key", ErrCorruptRecord)
	}
	if rec.LastObservedWallUnixNs < 0 {
		return netUUID, nodeUUID, fmt.Errorf("%w: negative wall clock", ErrCorruptRecord)
	}
	if err := validateOrigin(rec.ControllerOrigin); err != nil {
		return netUUID, nodeUUID, err
	}

	if rec.Pending {
		if rec.PendingCandidate.PolicyRevision == 0 || rec.PendingCandidate.PolicyRevision > rec.RevisionFloor {
			return netUUID, nodeUUID, fmt.Errorf("%w: invalid pending_policy_revision", ErrCorruptRecord)
		}
		if rec.PendingCandidate.HistoryEpoch == 0 || rec.PendingCandidate.Seq == 0 {
			return netUUID, nodeUUID, fmt.Errorf("%w: invalid pending epoch/seq", ErrCorruptRecord)
		}
	} else if rec.PendingCandidate != (CandidateMeta{}) {
		return netUUID, nodeUUID, fmt.Errorf("%w: non-zero pending fields when pending=false", ErrCorruptRecord)
	}

	if rec.HasCommitted {
		if rec.CommittedInstall.PolicyRevision == 0 || rec.CommittedInstall.PolicyRevision > rec.RevisionFloor {
			return netUUID, nodeUUID, fmt.Errorf("%w: invalid committed_policy_revision", ErrCorruptRecord)
		}
		if rec.CommittedInstall.HistoryEpoch == 0 || rec.CommittedInstall.Seq == 0 {
			return netUUID, nodeUUID, fmt.Errorf("%w: invalid committed epoch/seq", ErrCorruptRecord)
		}
	} else if rec.CommittedInstall != (CandidateMeta{}) {
		return netUUID, nodeUUID, fmt.Errorf("%w: non-zero committed fields when has_committed=false", ErrCorruptRecord)
	}

	return netUUID, nodeUUID, nil
}

// EncodeRecord serializes and authenticates an ADR-089 v2 state record.
func EncodeRecord(key HMACKey, rec Record) ([]byte, error) {
	keyBytes, ok := key.bytes()
	if !ok {
		return nil, ErrKeyCorruptOrMissing
	}
	defer clear(keyBytes[:])

	netUUID, nodeUUID, err := validateRecordInvariants(&rec)
	if err != nil {
		return nil, err
	}

	originLen := len(rec.ControllerOrigin)
	totalLen := FixedRecordBytes + originLen
	if totalLen > MaxRecordBytes {
		return nil, fmt.Errorf("%w: record exceeds maximum %d bytes", ErrCorruptRecord, MaxRecordBytes)
	}

	buf := make([]byte, totalLen)
	copy(buf[0:8], recordMagic[:])
	binary.BigEndian.PutUint16(buf[8:10], FormatVersion)
	if rec.Pending {
		buf[10] = 1
	}
	if rec.HasCommitted {
		buf[11] = 1
	}
	binary.BigEndian.PutUint32(buf[12:16], uint32(totalLen)) // #nosec G115 -- totalLen bounded <= MaxRecordBytes (2402)
	copy(buf[16:32], rec.BootID[:])
	copy(buf[32:48], netUUID[:])
	copy(buf[48:64], nodeUUID[:])
	copy(buf[64:96], rec.MachinePublicKey[:])
	copy(buf[96:128], rec.NodePublicKey[:])
	binary.BigEndian.PutUint64(buf[128:136], uint64(rec.LastObservedWallUnixNs)) // #nosec G115 -- validated >= 0
	binary.BigEndian.PutUint64(buf[136:144], rec.RevisionFloor)

	binary.BigEndian.PutUint64(buf[144:152], rec.PendingCandidate.PolicyRevision)
	binary.BigEndian.PutUint64(buf[152:160], rec.PendingCandidate.HistoryEpoch)
	binary.BigEndian.PutUint64(buf[160:168], rec.PendingCandidate.Seq)
	copy(buf[168:200], rec.PendingCandidate.EnvelopeDigest[:])
	copy(buf[200:232], rec.PendingCandidate.AuthDigest[:])

	binary.BigEndian.PutUint64(buf[232:240], rec.CommittedInstall.PolicyRevision)
	binary.BigEndian.PutUint64(buf[240:248], rec.CommittedInstall.HistoryEpoch)
	binary.BigEndian.PutUint64(buf[248:256], rec.CommittedInstall.Seq)
	copy(buf[256:288], rec.CommittedInstall.EnvelopeDigest[:])
	copy(buf[288:320], rec.CommittedInstall.AuthDigest[:])

	binary.BigEndian.PutUint16(buf[320:322], uint16(originLen)) // #nosec G115 -- originLen bounded <= MaxControllerOriginBytes (2048)
	copy(buf[322:322+originLen], rec.ControllerOrigin)

	mac := computeMAC(keyBytes, buf[:totalLen-32])
	copy(buf[totalLen-32:totalLen], mac[:])
	return buf, nil
}

// DecodeAndVerifyRecord verifies bounds, magic, version, HMAC-SHA-256 tag in
// constant time, all v2 invariants, and binding against expected identity.
func DecodeAndVerifyRecord(key HMACKey, raw []byte, expected *ExpectedBinding) (*Record, error) {
	keyBytes, ok := key.bytes()
	if !ok {
		return nil, ErrKeyCorruptOrMissing
	}
	defer clear(keyBytes[:])

	// ADR-089: only the magic and version precede the v2 layout checks.
	if len(raw) < 10 {
		return nil, fmt.Errorf("%w: truncated header", ErrCorruptRecord)
	}
	if string(raw[0:8]) != string(recordMagic[:]) {
		return nil, fmt.Errorf("%w: bad magic", ErrCorruptRecord)
	}
	ver := binary.BigEndian.Uint16(raw[8:10])
	if ver != FormatVersion {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, ver)
	}
	if len(raw) < FixedRecordBytes+1 || len(raw) > MaxRecordBytes {
		return nil, fmt.Errorf("%w: length %d out of bounds", ErrCorruptRecord, len(raw))
	}
	declaredLen := binary.BigEndian.Uint32(raw[12:16])
	if int(declaredLen) != len(raw) {
		return nil, fmt.Errorf("%w: record_len mismatch", ErrCorruptRecord)
	}

	// Verify HMAC in constant time before decoding payload fields (ADR-058).
	tagOffset := len(raw) - 32
	expectedMAC := computeMAC(keyBytes, raw[:tagOffset])
	if subtle.ConstantTimeCompare(expectedMAC[:], raw[tagOffset:]) != 1 {
		return nil, ErrInvalidMAC
	}

	if raw[10] > 1 || raw[11] > 1 {
		return nil, fmt.Errorf("%w: invalid boolean flag", ErrCorruptRecord)
	}
	originLen := int(binary.BigEndian.Uint16(raw[320:322]))
	if originLen < 1 || originLen > MaxControllerOriginBytes || FixedRecordBytes+originLen != len(raw) {
		return nil, fmt.Errorf("%w: origin length mismatch", ErrCorruptRecord)
	}

	wallNs := binary.BigEndian.Uint64(raw[128:136])
	if wallNs > 1<<63-1 {
		return nil, fmt.Errorf("%w: negative wall timestamp", ErrCorruptRecord)
	}

	var netUUID, nodeUUID [16]byte
	copy(netUUID[:], raw[32:48])
	copy(nodeUUID[:], raw[48:64])

	rec := &Record{
		NetworkID:              FormatUUIDBytes(netUUID),
		RecipientNodeID:        FormatUUIDBytes(nodeUUID),
		LastObservedWallUnixNs: int64(wallNs),
		RevisionFloor:          binary.BigEndian.Uint64(raw[136:144]),
		Pending:                raw[10] == 1,
		PendingCandidate: CandidateMeta{
			PolicyRevision: binary.BigEndian.Uint64(raw[144:152]),
			HistoryEpoch:   binary.BigEndian.Uint64(raw[152:160]),
			Seq:            binary.BigEndian.Uint64(raw[160:168]),
		},
		HasCommitted: raw[11] == 1,
		CommittedInstall: CandidateMeta{
			PolicyRevision: binary.BigEndian.Uint64(raw[232:240]),
			HistoryEpoch:   binary.BigEndian.Uint64(raw[240:248]),
			Seq:            binary.BigEndian.Uint64(raw[248:256]),
		},
		ControllerOrigin: string(raw[322 : 322+originLen]),
	}
	copy(rec.BootID[:], raw[16:32])
	copy(rec.MachinePublicKey[:], raw[64:96])
	copy(rec.NodePublicKey[:], raw[96:128])
	copy(rec.PendingCandidate.EnvelopeDigest[:], raw[168:200])
	copy(rec.PendingCandidate.AuthDigest[:], raw[200:232])
	copy(rec.CommittedInstall.EnvelopeDigest[:], raw[256:288])
	copy(rec.CommittedInstall.AuthDigest[:], raw[288:320])

	if _, _, err := validateRecordInvariants(rec); err != nil {
		return nil, err
	}

	if expected != nil {
		if rec.NetworkID != expected.NetworkID ||
			rec.RecipientNodeID != expected.RecipientNodeID ||
			rec.MachinePublicKey != expected.MachinePublicKey ||
			rec.NodePublicKey != expected.NodePublicKey ||
			rec.ControllerOrigin != expected.ControllerOrigin {
			return nil, ErrIdentityMismatch
		}
	}
	return rec, nil
}

func computeMAC(key [HMACKeySize]byte, payload []byte) [32]byte {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(macDomain))
	_, _ = mac.Write(payload)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// Store persists and loads ADR-089 protected installation records.
type Store interface {
	Load(expected ExpectedBinding, enrolled bool) (*Record, bool, error)
	Save(rec Record) error
	Invalidate() error
	CurrentBootID() ([16]byte, error)
}

// FormatSummary returns a safe diagnostic string without secrets (AB-21).
func FormatSummary(rec *Record) string {
	if rec == nil {
		return "install_state(none)"
	}
	return fmt.Sprintf(
		"install_state(floor=%d pending=%v pending_rev=%d committed=%v committed_rev=%d)",
		rec.RevisionFloor,
		rec.Pending,
		rec.PendingCandidate.PolicyRevision,
		rec.HasCommitted,
		rec.CommittedInstall.PolicyRevision,
	)
}

// NormalizeOrigin trims whitespace only to reject unnormalized/invalid input;
// origins are compared byte-for-byte after validation.
func NormalizeOrigin(origin string) (string, error) {
	if strings.TrimSpace(origin) != origin {
		return "", fmt.Errorf("%w: unnormalized whitespace in origin", ErrCorruptRecord)
	}
	if err := validateOrigin(origin); err != nil {
		return "", err
	}
	return origin, nil
}
