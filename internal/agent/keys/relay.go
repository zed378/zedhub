package keys

import (
	"crypto/ed25519"
	"errors"

	"github.com/zed378/zedhub/internal/relayproto"
)

// ErrMachineKeyUnavailable reports that the identity holds no usable machine
// private key.
var ErrMachineKeyUnavailable = errors.New("machine key unavailable")

// SignRelayProof signs the relay possession proof with the machine key without
// exporting the key (ADR-176). It builds the domain-separated transcript itself,
// so a relay cannot obtain a signature over bytes that it chose.
func (i *Identity) SignRelayProof(params relayproto.ProofTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	material := i.privateMaterial()
	if material == nil || len(material.machinePrivate) != ed25519.PrivateKeySize {
		return [relayproto.SignatureSize]byte{}, ErrMachineKeyUnavailable
	}
	return relayproto.SignProof(material.machinePrivate, params)
}
