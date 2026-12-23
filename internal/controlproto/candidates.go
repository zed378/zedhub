package controlproto

import (
	"fmt"

	"github.com/zed378/zedhub/internal/candidateaddr"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ValidatePeerPathFields checks home_relay_id and candidates of a PeerView
// (ADR-180). It checks the form of a candidate and not its address range: the
// controller drops forbidden ranges, and the agent checks each one again before
// it probes, so one bad candidate never costs the whole netmap.
func ValidatePeerPathFields(peer *controlv1.PeerView, minor uint32) error {
	if minor < 1 && (peer.GetHomeRelayId() != "" || len(peer.GetCandidates()) != 0) {
		return fmt.Errorf("%w: home_relay_id and candidates prohibited on protocol 1.0", ErrMalformedMessage)
	}
	if id := peer.GetHomeRelayId(); id != "" {
		if err := ValidateCanonicalUUID(id); err != nil {
			return err
		}
	}
	if len(peer.GetCandidates()) == 0 {
		return nil
	}
	if len(peer.GetCandidates())+len(peer.GetEndpoints()) > MaxCandidatesPerPeer {
		return fmt.Errorf("%w: candidates and endpoints exceed %d", ErrCollectionLimit, MaxCandidatesPerPeer)
	}
	prev := ""
	for _, c := range peer.GetCandidates() {
		if _, err := candidateaddr.Parse(c); err != nil {
			return fmt.Errorf("%w: invalid peer candidate", ErrInvalidField)
		}
		if c <= prev {
			return fmt.Errorf("%w: peer candidates not in ascending order", ErrInvalidField)
		}
		prev = c
	}
	return nil
}

// ValidateSetHomeRelayRequest validates a protocol 1.1 SetHomeRelayRequest. An
// empty relay_id clears the value (ADR-180).
func ValidateSetHomeRelayRequest(req *controlv1.SetHomeRelayRequest) error {
	if req == nil || hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: invalid set_home_relay", ErrMalformedMessage)
	}
	if req.RelayId == "" {
		return nil
	}
	return ValidateCanonicalUUID(req.RelayId)
}

// ValidateSetHomeRelayResponse validates a protocol 1.1 SetHomeRelayResponse.
func ValidateSetHomeRelayResponse(resp *controlv1.SetHomeRelayResponse) error {
	if resp == nil || hasUnknownFields(resp.ProtoReflect()) {
		return fmt.Errorf("%w: invalid set_home_relay_response", ErrMalformedMessage)
	}
	return nil
}

// ValidatePublishCandidatesRequest checks the form of a request, not the address
// ranges: an unusual interface must not end the stream of an honest node, so the
// controller drops forbidden addresses instead (P2-03 section 9.2).
func ValidatePublishCandidatesRequest(req *controlv1.PublishCandidatesRequest) error {
	if req == nil || hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: invalid publish_candidates", ErrMalformedMessage)
	}
	if len(req.Candidates) > MaxCandidatesPerPeer {
		return fmt.Errorf("%w: candidates exceed %d", ErrCollectionLimit, MaxCandidatesPerPeer)
	}
	for i, c := range req.Candidates {
		if c == nil {
			return fmt.Errorf("%w: nil candidate", ErrInvalidField)
		}
		if c.Class != controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL && c.Class != controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE {
			return fmt.Errorf("%w: invalid candidate class", ErrInvalidField)
		}
		if _, err := candidateaddr.Parse(c.AddrPort); err != nil {
			return fmt.Errorf("%w: invalid candidate", ErrInvalidField)
		}
		for _, other := range req.Candidates[:i] {
			if other.AddrPort == c.AddrPort {
				return fmt.Errorf("%w: duplicate candidate", ErrInvalidField)
			}
		}
	}
	return nil
}

// ValidatePublishCandidatesResponse validates a protocol 1.1 PublishCandidatesResponse.
func ValidatePublishCandidatesResponse(resp *controlv1.PublishCandidatesResponse) error {
	if resp == nil || hasUnknownFields(resp.ProtoReflect()) || resp.AcceptedCount > MaxCandidatesPerPeer {
		return fmt.Errorf("%w: invalid publish_candidates_response", ErrMalformedMessage)
	}
	return nil
}
