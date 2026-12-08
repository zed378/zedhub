package controlproto

import (
	"errors"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// AB-04: malformed in-memory payloads must fail validation without crashing.
func TestAB04ValidateNilPayloadBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check func() error
	}{
		{"agent hello", func() error {
			return ValidateAgentMessage(&controlv1.AgentMessage{Payload: (*controlv1.AgentMessage_Hello)(nil)})
		}},
		{"agent challenge", func() error {
			return ValidateAgentMessage(&controlv1.AgentMessage{Payload: (*controlv1.AgentMessage_ChallengeRequest)(nil)})
		}},
		{"agent proof", func() error {
			return ValidateAgentMessage(&controlv1.AgentMessage{Payload: (*controlv1.AgentMessage_Proof)(nil)})
		}},
		{"agent enroll", func() error {
			return ValidateAgentMessage(&controlv1.AgentMessage{Payload: (*controlv1.AgentMessage_Enroll)(nil)})
		}},
		{"agent netmap", func() error {
			return ValidateAgentMessage(&controlv1.AgentMessage{Payload: (*controlv1.AgentMessage_NetmapRequest)(nil)})
		}},
		{"controller hello", func() error {
			return ValidateControllerMessage(&controlv1.ControllerMessage{Payload: (*controlv1.ControllerMessage_Hello)(nil)})
		}},
		{"controller challenge", func() error {
			return ValidateControllerMessage(&controlv1.ControllerMessage{Payload: (*controlv1.ControllerMessage_Challenge)(nil)})
		}},
		{"controller proof", func() error {
			return ValidateControllerMessage(&controlv1.ControllerMessage{Payload: (*controlv1.ControllerMessage_ProofResult)(nil)})
		}},
		{"controller enroll", func() error {
			return ValidateControllerMessage(&controlv1.ControllerMessage{Payload: (*controlv1.ControllerMessage_EnrollResult)(nil)})
		}},
		{"controller netmap", func() error {
			return ValidateControllerMessage(&controlv1.ControllerMessage{Payload: (*controlv1.ControllerMessage_Netmap)(nil)})
		}},
		{"controller keepalive", func() error {
			return ValidateControllerMessage(&controlv1.ControllerMessage{Payload: (*controlv1.ControllerMessage_Keepalive)(nil)})
		}},
		{"netmap snapshot", func() error {
			return ValidateNetmapEnvelope(&controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: testNetworkUUID, RecipientNodeId: testNodeUUID, Seq: 1, Payload: (*controlv1.NetmapEnvelope_Snapshot)(nil)})
		}},
		{"netmap delta", func() error {
			return ValidateNetmapEnvelope(&controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: testNetworkUUID, RecipientNodeId: testNodeUUID, Seq: 2, BaseSeq: 1, Payload: (*controlv1.NetmapEnvelope_Delta)(nil)})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() != nil {
					t.Error("validator panicked on typed-nil payload")
				}
			}()
			if err := tc.check(); !errors.Is(err, ErrMalformedMessage) && !errors.Is(err, ErrUnsupportedVersion) {
				t.Errorf("error = %v, want malformed message or unsupported version", err)
			}
		})
	}
}

// AB-04: the exported materialized-snapshot validator also accepts caller input.
func TestAB04ValidateStrictSnapshotNil(t *testing.T) {
	for _, snap := range []*controlv1.NetmapSnapshot{nil, {}} {
		t.Run(map[bool]string{true: "nil", false: "empty"}[snap == nil], func(t *testing.T) {
			defer func() {
				if recover() != nil {
					t.Error("validator panicked on missing snapshot")
				}
			}()
			if err := ValidateStrictP1Snapshot(snap, testNetworkUUID, testNodeUUID); !errors.Is(err, ErrInvalidField) {
				t.Errorf("error = %v, want invalid field", err)
			}
		})
	}
}
