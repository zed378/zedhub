package localapi

import (
	"net/netip"
	"slices"
	"unicode/utf8"
)

// Error codes that the exit method can return besides the general ones.
const (
	CodeBusy          = "BUSY"
	CodeUnimplemented = "UNIMPLEMENTED"
	CodeNotConnected  = "NOT_CONNECTED"
	CodePeerNotFound  = "PEER_NOT_FOUND"
	CodePolicyDenied  = "POLICY_DENIED"
	CodeExitOffered   = "EXIT_OFFERED"    // this node offers to be an exit itself
	CodeDNSRequired   = "DNS_REQUIRED"    // no public resolver is known
	CodeDNSNotManaged = "DNS_NOT_MANAGED" // dnsMode is "none"
)

// Actions of ExitRequest.
const (
	ExitList  = "list"
	ExitSet   = "set"
	ExitClear = "clear"
)

// Values of StatusResult.ExitState (ADR-216). Only ExitActive lets traffic out.
const (
	ExitActive  = "active"
	ExitBlocked = "blocked" // the tunnel is down, or the choice cannot be read
	ExitOffline = "offline" // there is no path to the exit
	ExitRevoked = "revoked" // the approval or the policy rule ended
)

// MaxExitDNS bounds the resolvers of one request.
const MaxExitDNS = 3

// ExitRequest changes or lists the exit that this host uses.
type ExitRequest struct {
	Action   string       `json:"action"`
	Node     string       `json:"node,omitempty"` // node ID or name
	AllowLAN bool         `json:"allow_lan,omitempty"`
	DNS      []netip.Addr `json:"dns,omitempty"`
}

// ExitResult lists the exits that the policy allows for this node.
type ExitResult struct {
	Exits []ExitNode `json:"exits"`
}

type ExitNode struct {
	NodeID   string   `json:"nodeID"`
	Name     string   `json:"name"`
	Families []string `json:"families"`
	Selected bool     `json:"selected"`
}

// DecodeExitRequest strictly decodes and validates an exit payload.
func DecodeExitRequest(data []byte) (ExitRequest, error) {
	var p ExitRequest
	if err := decodePayload(data, &p); err != nil {
		return ExitRequest{}, err
	}
	switch p.Action {
	case ExitSet:
		if p.Node == "" || len(p.Node) > MaxPeerSelectorBytes || !utf8.ValidString(p.Node) || len(p.DNS) > MaxExitDNS {
			return ExitRequest{}, ErrInvalidRequest
		}
		for i, a := range p.DNS {
			if !a.IsValid() || a.Zone() != "" || a.Is4In6() || slices.Contains(p.DNS[:i], a) {
				return ExitRequest{}, ErrInvalidRequest
			}
		}
	case ExitList, ExitClear:
		if p.Node != "" || p.AllowLAN || len(p.DNS) != 0 {
			return ExitRequest{}, ErrInvalidRequest
		}
	default:
		return ExitRequest{}, ErrInvalidRequest
	}
	return p, nil
}
