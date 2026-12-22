// Package relaykey implements custody, formatting, redaction, and active-key
// selection for the controller's Ed25519 relay-token signing keys (P2-04
// sections 5.2, 14.1, 14.2, ADR-076, AB-21).
package relaykey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	// SeedSize is the exact byte length of a stored Ed25519 signing-key seed file (P2-04 section 14.1).
	SeedSize = ed25519.SeedSize
	// KeyIDSize is the byte length of a relay signing key_id (P2-04 section 13.1).
	KeyIDSize = relaytoken.KeyIDSize
	// PublicKeySize is the byte length of an Ed25519 public key.
	PublicKeySize = relaytoken.PublicKeySize
	// FileSuffix is the fixed suffix appended to lowercase hex key_id filenames.
	FileSuffix = ".key"
	// KeyIDHexLength is the exact hex character length of an encoded key_id.
	KeyIDHexLength = KeyIDSize * 2
	// MaxDirEntries bounds directory enumeration in List to avoid unbounded memory use.
	MaxDirEntries = 1024

	redactedText = "[REDACTED]"
)

var (
	// ErrUnsupportedPlatform is returned when root-only custody operations run on non-Linux hosts.
	ErrUnsupportedPlatform = errors.New("relaykey: key custody is supported only on Linux")
	// ErrInvalidConfig indicates an empty, root, or unsafe key directory configuration (AB-21 safe).
	ErrInvalidConfig = errors.New("relaykey: invalid key directory configuration")
	// ErrInvalidDir indicates the key directory is missing, symlinked, or has unsafe ownership/mode.
	ErrInvalidDir = errors.New("relaykey: key directory missing or unsafe permissions")
	// ErrInvalidFile indicates a key file has unsafe type, link count, ownership, mode, or size.
	ErrInvalidFile = errors.New("relaykey: key file has invalid format or unsafe permissions")
	// ErrInvalidName indicates a key_id or filename does not match the required format.
	ErrInvalidName = errors.New("relaykey: invalid key identifier or filename")
	// ErrInvalidKey indicates an uninitialized or zeroed Key value.
	ErrInvalidKey = errors.New("relaykey: signing key is not initialized")
	// ErrKeyIDMismatch indicates a loaded seed derives a key_id different from its filename.
	ErrKeyIDMismatch = errors.New("relaykey: derived key_id does not match filename")
	// ErrKeyExists indicates Generate would replace an existing key file.
	ErrKeyExists = errors.New("relaykey: key file already exists")
	// ErrNotFound indicates the requested key file does not exist.
	ErrNotFound = errors.New("relaykey: key file not found")
	// ErrMarshalDenied forbids marshaling a Key to JSON or text (AB-21).
	ErrMarshalDenied = errors.New("relaykey: signing key cannot be marshaled")
	// ErrIO indicates a filesystem write, link, unlink, or sync failure without path details.
	ErrIO = errors.New("relaykey: filesystem operation failed")
)

// Key holds an Ed25519 private signing key behind two pointer levels so fmt,
// slog, and reflection cannot expose private bytes even inside an unexported
// struct field (AB-21, matching internal/controller/pepper.Secret).
type Key struct {
	value **[ed25519.PrivateKeySize]byte
}

// FromSeed derives an Ed25519 key pair from seed and wraps the private key in a
// redacted Key without retaining a reference to the caller's input.
func FromSeed(seed [SeedSize]byte) Key {
	priv := ed25519.NewKeyFromSeed(seed[:])
	defer clear(priv)
	copied := new([ed25519.PrivateKeySize]byte)
	copy(copied[:], priv)
	return Key{value: &copied}
}

// PublicKey returns the Ed25519 public key and true if k is initialized.
func (k Key) PublicKey() ([PublicKeySize]byte, bool) {
	if k.value == nil || *k.value == nil {
		return [PublicKeySize]byte{}, false
	}
	var pub [PublicKeySize]byte
	copy(pub[:], (**k.value)[ed25519.SeedSize:])
	return pub, true
}

// KeyID returns the derived 8-byte key_id and true if k is initialized.
func (k Key) KeyID() ([KeyIDSize]byte, bool) {
	pub, ok := k.PublicKey()
	if !ok {
		return [KeyIDSize]byte{}, false
	}
	return relaytoken.KeyID(pub), true
}

// Sign encodes and signs claims into a redacted relaytoken.Token without
// exposing private key bytes.
func (k Key) Sign(claims relaytoken.Claims) (relaytoken.Token, error) {
	if k.value == nil || *k.value == nil {
		return relaytoken.Token{}, ErrInvalidKey
	}
	return claims.Sign(ed25519.PrivateKey((**k.value)[:]))
}

// Zero clears the private key bytes in memory and marks k uninitialized (AB-21).
func (k Key) Zero() {
	if k.value == nil || *k.value == nil {
		return
	}
	clear((**k.value)[:])
	*k.value = nil
}

// String redacts the key from ordinary formatting (AB-21).
func (Key) String() string { return redactedText }

// GoString redacts the key from Go-syntax formatting (AB-21).
func (Key) GoString() string { return redactedText }

// Format redacts the key for every fmt format verb (AB-21).
func (Key) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue redacts the key when passed to slog (AB-21).
func (Key) LogValue() slog.Value { return slog.StringValue(redactedText) }

// MarshalJSON refuses to serialize a signing key (AB-21).
func (Key) MarshalJSON() ([]byte, error) { return nil, ErrMarshalDenied }

// MarshalText refuses to serialize a signing key (AB-21).
func (Key) MarshalText() ([]byte, error) { return nil, ErrMarshalDenied }

// Selection is the pure result returned by Select without I/O (P2-04 section 14.2).
type Selection struct {
	// HasActive reports whether SigningKeyID may sign new tokens at nowUnix.
	HasActive bool
	// SigningKeyID is the active signing key_id when HasActive is true.
	SigningKeyID [KeyIDSize]byte
	// Deletable holds sorted key_ids whose seed files may be deleted from disk.
	Deletable [][KeyIDSize]byte
}

// FileName returns the canonical seed filename for id.
func FileName(id [KeyIDSize]byte) string {
	return hex.EncodeToString(id[:]) + FileSuffix
}

// ParseFileName parses a strict lowercase hex key_id filename ending in FileSuffix.
// Zero key_ids are rejected to match store and verifier rules.
func ParseFileName(name string) ([KeyIDSize]byte, bool) {
	if len(name) != KeyIDHexLength+len(FileSuffix) || !strings.HasSuffix(name, FileSuffix) {
		return [KeyIDSize]byte{}, false
	}
	hexPart := name[:KeyIDHexLength]
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return [KeyIDSize]byte{}, false
		}
	}
	var id [KeyIDSize]byte
	if _, err := hex.Decode(id[:], []byte(hexPart)); err != nil {
		return [KeyIDSize]byte{}, false
	}
	if id == ([KeyIDSize]byte{}) {
		return [KeyIDSize]byte{}, false
	}
	return id, true
}

// Select chooses the active signing key and deletable key files from store
// metadata without I/O (P2-04 section 14.2).
//
// A key is deletable (and never selected to sign) when RetiredAt is set,
// CompromisedAt is set, or VerifyUntil has been reached (nowUnix >= *VerifyUntil).
// Among remaining keys with ActivateAt <= nowUnix, the newest ActivateAt wins;
// ties are broken deterministically by choosing the lexicographically larger key_id.
// Because ActivateAt > nowUnix is excluded, a backward clock jump cannot select
// a key that is not yet active.
func Select(keys []store.RelaySigningKey, nowUnix int64) Selection {
	deletableSet := make(map[[KeyIDSize]byte]struct{})
	for _, k := range keys {
		if k.KeyID == ([KeyIDSize]byte{}) {
			continue
		}
		if k.RetiredAt != nil || k.CompromisedAt != nil || (k.VerifyUntil != nil && nowUnix >= *k.VerifyUntil) {
			deletableSet[k.KeyID] = struct{}{}
		}
	}

	var sel Selection
	var bestActivate int64
	for _, k := range keys {
		if k.KeyID == ([KeyIDSize]byte{}) {
			continue
		}
		if _, dead := deletableSet[k.KeyID]; dead {
			continue
		}
		if k.ActivateAt > nowUnix {
			continue
		}
		if !sel.HasActive || k.ActivateAt > bestActivate ||
			(k.ActivateAt == bestActivate && bytes.Compare(k.KeyID[:], sel.SigningKeyID[:]) > 0) {
			sel.HasActive = true
			sel.SigningKeyID = k.KeyID
			bestActivate = k.ActivateAt
		}
	}

	if len(deletableSet) > 0 {
		sel.Deletable = make([][KeyIDSize]byte, 0, len(deletableSet))
		for id := range deletableSet {
			sel.Deletable = append(sel.Deletable, id)
		}
		sort.Slice(sel.Deletable, func(i, j int) bool {
			return bytes.Compare(sel.Deletable[i][:], sel.Deletable[j][:]) < 0
		})
	}
	return sel
}

// validateDirConfig normalizes path and dbDir and refuses empty, root, or
// overlapping paths (P2-04 section 14.1, ADR-076).
func validateDirConfig(path, dbDir string) (absPath, absDBDir string, err error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(dbDir) == "" {
		return "", "", ErrInvalidConfig
	}
	absPath, err = filepath.Abs(path)
	if err != nil {
		return "", "", ErrInvalidConfig
	}
	absPath = filepath.Clean(absPath)
	if absPath == filepath.VolumeName(absPath)+string(filepath.Separator) {
		return "", "", ErrInvalidConfig
	}
	absDBDir, err = filepath.Abs(dbDir)
	if err != nil {
		return "", "", ErrInvalidConfig
	}
	absDBDir = filepath.Clean(absDBDir)
	if isInsideDir(absPath, absDBDir) || isInsideDir(absDBDir, absPath) {
		return "", "", ErrInvalidConfig
	}
	return absPath, absDBDir, nil
}

func isInsideDir(target, dir string) bool {
	rel, err := filepath.Rel(dir, target)
	if err != nil {
		return true
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
