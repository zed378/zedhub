// Package identity persists non-secret enrollment identity separately from the
// authenticated installation record, as required by ADR-097 and ADR-101.
package identity

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/controlproto"
)

const (
	// MaxBytes bounds identity.json before parsing (ADR-101).
	MaxBytes = 4096
	// FileName is the ADR-101 state-directory entry.
	FileName = "identity.json"
	// FormatVersion identifies the first ADR-101 JSON encoding.
	FormatVersion = 1
)

var (
	ErrInvalid             = errors.New("invalid enrollment identity")
	ErrMissing             = errors.New("missing enrollment identity")
	ErrMismatch            = errors.New("enrollment identity mismatch")
	ErrStorage             = errors.New("enrollment identity storage failed")
	ErrUnsupportedPlatform = errors.New("enrollment identity storage is unsupported on this operating system")
)

// Record contains only the completed enrollment binding (ADR-101). ClientOpID
// retains opaque protocol bytes and is encoded as standard padded base64 in JSON.
type Record struct {
	Version      int    `json:"version"`
	ControllerID string `json:"controller_id"`
	NetworkID    string `json:"network_id"`
	NodeID       string `json:"node_id"`
	ClientOpID   []byte `json:"client_op_id"`
}

func valid(r Record) bool {
	return r.Version == FormatVersion &&
		controlproto.ValidateOpaqueID(r.ControllerID, 1, controlproto.MaxControllerIDBytes) == nil &&
		controlproto.ValidateCanonicalUUID(r.NetworkID) == nil &&
		controlproto.ValidateCanonicalUUID(r.NodeID) == nil &&
		len(r.ClientOpID) >= 1 && len(r.ClientOpID) <= 128
}

// Parse rejects unknown, repeated, missing, wrongly typed and trailing fields;
// no input is included in diagnostic errors (AB-04, AB-21).
func Parse(data []byte) (*Record, error) {
	if len(data) == 0 || len(data) > MaxBytes || !utf8.Valid(data) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, ErrInvalid
	}
	var r Record
	seen := make(map[string]bool, 5)
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, ErrInvalid
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return nil, ErrInvalid
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return nil, ErrInvalid
		}
		switch key {
		case "version":
			err = json.Unmarshal(value, &r.Version)
		case "controller_id":
			err = json.Unmarshal(value, &r.ControllerID)
		case "network_id":
			err = json.Unmarshal(value, &r.NetworkID)
		case "node_id":
			err = json.Unmarshal(value, &r.NodeID)
		case "client_op_id":
			var encoded string
			if json.Unmarshal(value, &encoded) != nil {
				return nil, ErrInvalid
			}
			r.ClientOpID, err = base64.StdEncoding.Strict().DecodeString(encoded)
			if err == nil && base64.StdEncoding.EncodeToString(r.ClientOpID) != encoded {
				return nil, ErrInvalid
			}
		default:
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, ErrInvalid
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(seen) != 5 {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF || !valid(r) {
		return nil, ErrInvalid
	}
	return &r, nil
}

// Encode validates the complete ADR-101 identity before persistence.
func Encode(r Record) ([]byte, error) {
	if !valid(r) {
		return nil, ErrInvalid
	}
	data, err := json.Marshal(r)
	if err != nil || len(data) > MaxBytes {
		return nil, ErrInvalid
	}
	return data, nil
}
