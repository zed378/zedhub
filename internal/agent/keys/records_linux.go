//go:build linux

package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math"
	"time"
)

const (
	roleMachine byte = 1
	roleNode    byte = 2
	roleDisco   byte = 3
)

func identityFromRecords(machineRecord, nodeRecord, discoRecord []byte) (*Identity, error) {
	if len(machineRecord) != 8+ed25519.PrivateKeySize || !validHeader(machineRecord[:8], roleMachine) {
		return nil, errors.New("invalid machine key record")
	}
	if len(nodeRecord) != 8+32+32+8+8 || !validHeader(nodeRecord[:8], roleNode) {
		return nil, errors.New("invalid node key record")
	}
	if len(discoRecord) != 8+32+32 || !validHeader(discoRecord[:8], roleDisco) {
		return nil, errors.New("invalid disco key record")
	}

	machinePrivate := append(ed25519.PrivateKey(nil), machineRecord[8:]...)
	derivedMachine := ed25519.NewKeyFromSeed(machinePrivate[:ed25519.SeedSize])
	if !equalBytes(derivedMachine, machinePrivate) {
		return nil, errors.New("invalid machine key material")
	}
	nodePrivate, nodePublic, err := validateX25519Record(nodeRecord[8:40], nodeRecord[40:72])
	if err != nil {
		return nil, errors.New("invalid node key material")
	}
	discoPrivate, discoPublic, err := validateX25519Record(discoRecord[8:40], discoRecord[40:72])
	if err != nil {
		return nil, errors.New("invalid disco key material")
	}
	createdNano := binary.BigEndian.Uint64(nodeRecord[72:80])
	expiresNano := binary.BigEndian.Uint64(nodeRecord[80:88])
	// P1-02 stores nonnegative Unix nanoseconds; reject wraparound before conversion.
	if createdNano > math.MaxInt64 || expiresNano > math.MaxInt64 {
		return nil, errors.New("invalid node key validity metadata")
	}
	created := time.Unix(0, int64(createdNano)).UTC()
	expires := time.Unix(0, int64(expiresNano)).UTC()
	if created.IsZero() || !expires.After(created) {
		return nil, errors.New("invalid node key validity metadata")
	}
	material := &identityMaterial{
		machinePrivate: machinePrivate,
		nodePrivate:    nodePrivate,
		discoPrivate:   discoPrivate,
	}
	identity := &Identity{
		material:  &material,
		createdAt: created,
		expiresAt: expires,
	}
	copy(identity.public.Machine[:], machinePrivate[ed25519.SeedSize:])
	copy(identity.public.Node[:], nodePublic[:])
	copy(identity.public.Disco[:], discoPublic[:])
	return identity, nil
}

func validateX25519Record(privateBytes, expectedPublic []byte) ([32]byte, [32]byte, error) {
	var privateValue, publicValue [32]byte
	if len(privateBytes) != 32 || len(expectedPublic) != 32 {
		return privateValue, publicValue, errors.New("invalid X25519 record length")
	}
	private, err := ecdh.X25519().NewPrivateKey(privateBytes)
	if err != nil {
		return privateValue, publicValue, err
	}
	copy(privateValue[:], private.Bytes())
	copy(publicValue[:], private.PublicKey().Bytes())
	if publicValue == ([32]byte{}) || !equalBytes(publicValue[:], expectedPublic) {
		return [32]byte{}, [32]byte{}, errors.New("invalid X25519 public key")
	}
	return privateValue, publicValue, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var different byte
	for i := range a {
		different |= a[i] ^ b[i]
	}
	return different == 0
}

func makeHeader(role byte) []byte {
	return []byte{'Z', 'H', 'K', 'E', 'Y', 1, role, 0}
}

func validHeader(header []byte, role byte) bool {
	return len(header) == 8 && string(header[:5]) == "ZHKEY" && header[5] == 1 && header[6] == role && header[7] == 0
}
