//go:build linux || windows || darwin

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
	maxKeyFileBytes = 64 << 10
	machineFile     = "machine.key"
	nodeFile        = "node.key"
	discoFile       = "disco.key"
	nextKeysFile    = "keys.next"
	commitKeysFile  = "keys.commit"
	nodeRecordSize  = 8 + 32 + 32 + 8 + 8
	discoRecordSize = 8 + 32 + 32
	stagedKeysSize  = nodeRecordSize + discoRecordSize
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

func (i *Identity) records() ([]byte, []byte, []byte, error) {
	if i.privateMaterial() == nil || len(i.privateMaterial().machinePrivate) != 64 {
		return nil, nil, nil, errors.New("invalid identity")
	}
	nodeKey, err := ecdh.X25519().NewPrivateKey(i.privateMaterial().nodePrivate[:])
	if err != nil {
		return nil, nil, nil, err
	}
	discoKey, err := ecdh.X25519().NewPrivateKey(i.privateMaterial().discoPrivate[:])
	if err != nil {
		return nil, nil, nil, err
	}
	machine := append(makeHeader(roleMachine), i.privateMaterial().machinePrivate...)
	node := make([]byte, 8+32+32+8+8)
	copy(node, makeHeader(roleNode))
	copy(node[8:40], i.privateMaterial().nodePrivate[:])
	copy(node[40:72], nodeKey.PublicKey().Bytes())
	created, expires := i.createdAt.UnixNano(), i.expiresAt.UnixNano()
	if created < 0 || expires <= created {
		return nil, nil, nil, errors.New("invalid node key validity metadata")
	}
	binary.BigEndian.PutUint64(node[72:80], uint64(created))
	binary.BigEndian.PutUint64(node[80:88], uint64(expires))
	disco := make([]byte, 8+32+32)
	copy(disco, makeHeader(roleDisco))
	copy(disco[8:40], i.privateMaterial().discoPrivate[:])
	copy(disco[40:72], discoKey.PublicKey().Bytes())
	return machine, node, disco, nil
}

func generateNextIdentity(current *Identity) (*Identity, error) {
	nodePrivate, nodePublic, err := generateX25519()
	if err != nil {
		return nil, errors.New("key storage: generate node identity failed")
	}
	discoPrivate, discoPublic, err := generateX25519()
	if err != nil {
		return nil, errors.New("key storage: generate disco identity failed")
	}
	now := time.Now().UTC()
	machinePrivate := append(ed25519.PrivateKey(nil), current.privateMaterial().machinePrivate...)
	material := &identityMaterial{
		machinePrivate: machinePrivate,
		nodePrivate:    nodePrivate,
		discoPrivate:   discoPrivate,
	}
	next := &Identity{
		material:  &material,
		createdAt: now,
		expiresAt: now.Add(nodeKeyLifetime),
	}
	copy(next.public.Machine[:], machinePrivate[ed25519.SeedSize:])
	next.public.Node = nodePublic
	next.public.Disco = discoPublic
	return next, nil
}

func parseStagedRecords(machineRecord, data []byte) (*Identity, error) {
	if len(data) != stagedKeysSize {
		return nil, errors.New("invalid staged key record size")
	}
	return identityFromRecords(machineRecord, data[:nodeRecordSize], data[nodeRecordSize:])
}
