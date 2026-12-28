package store

import "errors"

// Failures of policy operations (P3-05, ADR-197, ADR-201).
var (
	// ErrPolicyActive refuses echo grants in a network that has a policy.
	ErrPolicyActive = errors.New("the network uses a policy instead of echo grants")
	// ErrLegacyNotConvertible means that the echo grants cannot be written as a policy.
	ErrLegacyNotConvertible = errors.New("the echo grants cannot be converted")
	// ErrLegacyPreview means that the first policy is not the conversion of the echo grants.
	ErrLegacyPreview = errors.New("the first policy must equal the conversion of the echo grants")
)

const (
	// PolicyUpdatedChangeKind is the netmap_outbox change_kind of a publication.
	PolicyUpdatedChangeKind = "policy.updated"
	// NodeProtocolChangeKind marks a node whose netmap changed with its protocol version.
	NodeProtocolChangeKind = "node.protocol.changed"
	// MaxPolicyWarnings bounds the warnings of one answer (initial value).
	MaxPolicyWarnings = 100
	// MaxAuditPolicyWarnings bounds the warnings in one audit event (initial value).
	MaxAuditPolicyWarnings = 16
)

// PolicyIssue locates a problem in a policy. It never holds text of the document.
type PolicyIssue struct {
	Code    string
	Pointer string
	// Offset is the byte offset in the document, or -1.
	Offset int
}

// PolicyTestResult is the outcome of one test of a policy.
type PolicyTestResult struct {
	Passed      bool
	ActualAllow bool
}

// PolicyRejectedError tells why a submitted policy was refused. Tests is set only
// when the policy itself was valid and a test failed.
type PolicyRejectedError struct {
	Issue    PolicyIssue
	Revision uint64
	Tests    []PolicyTestResult
}

func (e *PolicyRejectedError) Error() string { return "invalid policy: " + e.Issue.Code }

// PolicyStatus is the policy of a network. Without a published policy, Document
// is the conversion of the echo grants, which still decide.
type PolicyStatus struct {
	NetworkID ID
	Active    bool
	// Revision is the policy_revision of the network. DocumentRevision is the one
	// at which the document was published, or 0.
	Revision         uint64
	DocumentRevision uint64
	Document         []byte
	Warnings         []PolicyIssue
	WarningCount     int
	// UnfilteredNodes names, by ID, the active nodes that get no peer because
	// their rules need the filter of protocol 1.2 and they are older (ADR-211).
	UnfilteredNodes []ID
	// UnroutedNodes names the active nodes whose view lacks subnet routes that the
	// policy gives them, because their agent is older than protocol 1.5 (ADR-214).
	UnroutedNodes []ID
	// ExitlessNodes is the same for exit nodes and protocol 1.6 (ADR-216).
	ExitlessNodes []ID
}

// PolicyTag guards an edit of the policy. Every change of the network moves it,
// because a policy is checked against the nodes and users of that moment.
func PolicyTag(networkID ID, revision uint64) Tag {
	return tagOf("policy", struct {
		NetworkID ID
		Revision  uint64
	}{networkID, revision})
}

// Tag returns the tag that the next change must name.
func (p PolicyStatus) Tag() Tag { return PolicyTag(p.NetworkID, p.Revision) }

// PolicyCheck is the result of a check that found no problem.
type PolicyCheck struct {
	Revision uint64
	Tests    []PolicyTestResult
	// UnfilteredNodes names, by ID, the active nodes that get no peer because
	// their rules need the filter of protocol 1.2 and they are older (ADR-211).
	UnfilteredNodes []ID
	// UnroutedNodes and ExitlessNodes are the same as in PolicyStatus.
	UnroutedNodes, ExitlessNodes []ID
}

// PolicyVersion describes one published policy.
type PolicyVersion struct {
	DocumentID    ID
	Revision      uint64
	SchemaVersion int
	CreatedBy     ID
	CreatedAt     int64
	Origin        string
	Current       bool
}

// PublishPolicyParams holds a policy to publish. The repository writes the audit
// event itself, because only the transaction knows the revisions.
type PublishPolicyParams struct {
	NetworkID  ID
	DocumentID ID
	Document   []byte
	UserID     ID
	Actor      string
	NowUnix    int64
}
