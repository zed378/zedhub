package keys

import (
	"crypto/ecdh"
	"errors"

	"github.com/zed378/zedhub/internal/disco"
)

// ErrDiscoKeyUnavailable reports that the identity holds no usable disco private
// key material.
var ErrDiscoKeyUnavailable = errors.New("disco key unavailable")

// DeriveDiscoPairKeys derives the directional disco AEAD key pair for one
// authorized peer without exposing the local disco private key or X25519
// shared secret (P2-02 section 11, ADR-172, FR-12, SC-04, AB-21).
func (i *Identity) DeriveDiscoPairKeys(networkID, localNodeID, peerNodeID string, peerDiscoPubKey [disco.PublicKeyBytes]byte) (disco.PairKeys, error) {
	material := i.privateMaterial()
	if material == nil {
		return disco.PairKeys{}, ErrDiscoKeyUnavailable
	}
	if err := disco.ValidatePublicKey(i.public.Disco[:]); err != nil {
		return disco.PairKeys{}, err
	}
	if err := disco.ValidatePublicKey(peerDiscoPubKey[:]); err != nil {
		return disco.PairKeys{}, err
	}
	localPriv, err := ecdh.X25519().NewPrivateKey(material.discoPrivate[:])
	if err != nil {
		return disco.PairKeys{}, ErrDiscoKeyUnavailable
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerDiscoPubKey[:])
	if err != nil {
		return disco.PairKeys{}, disco.ErrInvalidKey
	}
	shared, err := localPriv.ECDH(peerPub)
	if err != nil {
		return disco.PairKeys{}, disco.ErrInvalidKey
	}
	defer clear(shared)

	ctx := disco.Context{
		NetworkID:           networkID,
		SenderNodeID:        localNodeID,
		ReceiverNodeID:      peerNodeID,
		SenderDiscoPubKey:   i.public.Disco,
		ReceiverDiscoPubKey: peerDiscoPubKey,
	}
	return disco.DerivePairKeys(shared, ctx)
}
