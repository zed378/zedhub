//go:build linux || darwin

package keys

import (
	"encoding/binary"
	"math"
	"testing"
)

// P1-02 must reject unsigned timestamps that would wrap into a past identity.
func TestRecordsRejectTimestampOverflow(t *testing.T) {
	identity, err := Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	machine := append(makeHeader(roleMachine), identity.privateMaterial().machinePrivate...)
	node := append(makeHeader(roleNode), identity.privateMaterial().nodePrivate[:]...)
	node = append(node, identity.public.Node[:]...)
	node = binary.BigEndian.AppendUint64(node, math.MaxUint64-100)
	node = binary.BigEndian.AppendUint64(node, math.MaxUint64-1)
	disco := append(makeHeader(roleDisco), identity.privateMaterial().discoPrivate[:]...)
	disco = append(disco, identity.public.Disco[:]...)
	if _, err := identityFromRecords(machine, node, disco); err == nil {
		t.Fatal("overflowing timestamps were accepted")
	}
}
