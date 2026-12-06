package identity

import (
	"encoding/json"
)

// PendingFileName is the durable retry entry written before ENROLL (ADR-105).
const PendingFileName = "enrollment-pending.json"

// Pending retains only non-secret retry context. The pre-auth credential must
// be supplied again by the operator after restart; it has no field here (ADR-105).
type Pending struct {
	Version       int    `json:"version"`
	ControllerID  string `json:"controller_id"`
	ControllerURL string `json:"controller_url,omitempty"`
	NetworkID     string `json:"network_id"`
	ClientOpID    []byte `json:"client_op_id"`
}

// ParsePending applies the ADR-101 strict JSON and size bound to the ADR-105
// binding, rejecting unknown fields including credential and node ID fields.
func ParsePending(data []byte) (*Pending, error) {
	r, err := parseBinding(data, true)
	if err != nil {
		return nil, err
	}
	return &Pending{Version: r.Version, ControllerID: r.ControllerID, ControllerURL: r.ControllerURL, NetworkID: r.NetworkID, ClientOpID: r.ClientOpID}, nil
}

// EncodePending validates before persistence and never serializes a credential
// or untrusted extra JSON fields (ADR-105, AB-21).
func EncodePending(p Pending) ([]byte, error) {
	if !validBinding(p.Version, p.ControllerID, p.NetworkID, p.ClientOpID) || !validControllerURL(p.ControllerURL) {
		return nil, ErrInvalid
	}
	data, err := json.Marshal(p)
	if err != nil || len(data) > MaxBytes {
		return nil, ErrInvalid
	}
	return data, nil
}
