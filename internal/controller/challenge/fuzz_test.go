package challenge

import (
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	fuzzValidNetwork = "11111111-1111-4111-8111-111111111111"
	fuzzValidNode    = "22222222-2222-4222-8222-222222222222"
)

// FuzzValidateIssueInput exercises the challenge ledger's pre-issuance
// validation with bounded byte-derived fields. The validator must never panic,
// and acceptance must imply the complete protocol invariants used by Issue.
func FuzzValidateIssueInput(f *testing.F) {
	f.Add([]byte(fuzzValidNetwork), []byte(""), byte(2), byte(1), byte(0))            // valid ENROLL
	f.Add([]byte(fuzzValidNetwork), []byte(fuzzValidNode), byte(1), byte(1), byte(0)) // valid AUTHENTICATE
	f.Add([]byte(fuzzValidNetwork), []byte(""), byte(2), byte(1), byte(0))            // unsupported operation
	f.Add([]byte(fuzzValidNetwork), []byte(""), byte(0), byte(2), byte(0))            // unsupported major
	f.Add([]byte(fuzzValidNetwork), []byte(""), byte(1), byte(1), byte(4))            // later minor
	f.Add([]byte(fuzzValidNetwork), []byte(""), byte(1), byte(1), byte(255))          // unsupported minor

	f.Fuzz(func(t *testing.T, networkBytes, nodeBytes []byte, operationByte, major, minor byte) {
		if len(networkBytes) > 256 || len(nodeBytes) > 256 {
			t.Skip("bounded fuzz input")
		}
		operation := controlv1.MachineChallengeOperation(operationByte % 4)
		networkID := string(networkBytes)
		nodeID := string(nodeBytes)
		in := IssueInput{
			Operation:       operation,
			NetworkID:       networkID,
			NodeID:          nodeID,
			SelectedVersion: controlproto.ProtocolVersion{Major: uint32(major), Minor: uint32(minor)},
		}

		firstErr := validateIssueInput(in)
		secondErr := validateIssueInput(in)
		if (firstErr == nil) != (secondErr == nil) {
			t.Fatalf("validation is not idempotent: first=%v second=%v", firstErr, secondErr)
		}
		if firstErr != nil {
			return
		}
		if in.SelectedVersion.Major != controlproto.SupportedProtocolMajor || in.SelectedVersion.Minor > controlproto.MaxSupportedProtocolMinor {
			t.Fatalf("accepted unsupported version %+v", in.SelectedVersion)
		}
		switch in.Operation {
		case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL:
			if in.NodeID != "" {
				t.Fatal("accepted ENROLL input with node id")
			}
		case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE:
			if in.NodeID == "" {
				t.Fatal("accepted AUTHENTICATE input with empty node id")
			}
		}
	})
}

func TestValidateIssueInputMonotonicInvalidity(t *testing.T) {
	base := IssueInput{
		Operation:       controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkID:       fuzzValidNetwork,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
	}
	if err := validateIssueInput(base); err != nil {
		t.Fatalf("valid base rejected: %v", err)
	}
	mutated := base
	mutated.NodeID = fuzzValidNode
	if err := validateIssueInput(mutated); err == nil {
		t.Fatal("adding a node id made ENROLL validation remain valid")
	}
	mutated = base
	mutated.NetworkID = "not-a-uuid"
	if err := validateIssueInput(mutated); err == nil {
		t.Fatal("malformed network id remained valid")
	}
}
