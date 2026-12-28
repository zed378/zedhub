package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/policy"
	"github.com/zed378/zedhub/internal/controller/store"
)

// maxPolicyChecks bounds the policies that are checked at the same time (initial
// value, ADR-197). The per-user write allowance bounds the rate.
const maxPolicyChecks = 2

type policyIssueView struct {
	Code       string `json:"code"`
	Pointer    string `json:"pointer"`
	ByteOffset *int   `json:"byteOffset,omitempty"`
	Expected   string `json:"expected,omitempty"`
	Actual     string `json:"actual,omitempty"`
}

type policyTestView struct {
	Index  int  `json:"index"`
	Passed bool `json:"passed"`
}

type nodeListView struct {
	Count   int      `json:"count"`
	NodeIDs []string `json:"nodeIds"`
}

type policyView struct {
	Mode                     string            `json:"mode"`
	Revision                 string            `json:"revision"`
	DocumentRevision         *string           `json:"documentRevision"`
	Policy                   json.RawMessage   `json:"policy"`
	Warnings                 []policyIssueView `json:"warnings"`
	WarningCount             int               `json:"warningCount"`
	NodesWithoutPortFilter   nodeListView      `json:"nodesWithoutPortFilter"`
	NodesWithoutSubnetRoutes nodeListView      `json:"nodesWithoutSubnetRoutes"`
	NodesWithoutExitNodes    nodeListView      `json:"nodesWithoutExitNodes"`
}

func decimal(n uint64) string { return strconv.FormatUint(n, 10) }

func viewNodeList(ids []store.ID) nodeListView {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return nodeListView{Count: len(out), NodeIDs: out}
}

func viewIssue(i store.PolicyIssue) policyIssueView {
	v := policyIssueView{Code: i.Code, Pointer: i.Pointer}
	if i.Offset >= 0 {
		v.ByteOffset = &i.Offset
	}
	return v
}

func viewTests(results []store.PolicyTestResult) []policyTestView {
	out := make([]policyTestView, 0, len(results))
	for i, r := range results {
		out = append(out, policyTestView{Index: i, Passed: r.Passed})
	}
	return out
}

func writePolicy(req *request, p *store.PolicyStatus) error {
	v := policyView{
		Mode:                     "legacy",
		Revision:                 decimal(p.Revision),
		Policy:                   p.Document,
		Warnings:                 make([]policyIssueView, 0, len(p.Warnings)),
		WarningCount:             p.WarningCount,
		NodesWithoutPortFilter:   viewNodeList(p.UnfilteredNodes),
		NodesWithoutSubnetRoutes: viewNodeList(p.UnroutedNodes),
		NodesWithoutExitNodes:    viewNodeList(p.ExitlessNodes),
	}
	if p.Active {
		at := decimal(p.DocumentRevision)
		v.Mode, v.DocumentRevision = "active", &at
	}
	for _, w := range p.Warnings {
		v.Warnings = append(v.Warnings, viewIssue(w))
	}
	req.w.Header().Set("ETag", etag(p.Tag()))
	writeJSON(req.w, http.StatusOK, v)
	return nil
}

// policyProblem describes a refused policy. It holds places and fixed codes, no
// text of the document (AB-21).
func policyProblem(issue store.PolicyIssue, revision *uint64, tests []store.PolicyTestResult) *ProblemDetails {
	v := viewIssue(issue)
	p := problem(http.StatusUnprocessableEntity, "invalid-policy", "Policy validation failed", "The policy has a problem at the named place.")
	switch policy.Code(issue.Code) {
	case policy.CodeInvalidJSON, policy.CodeDuplicateField, policy.CodeUnknownField, policy.CodeDepthExceeded:
		p.Status = http.StatusBadRequest
	case policy.CodeAssertionFailed:
		p = problem(http.StatusUnprocessableEntity, "policy-assertion", "Policy assertion failed", "A test of the policy gives another result than expected.")
		v.Expected, v.Actual = "allow", "deny"
		for _, t := range tests {
			if t.Passed {
				continue
			}
			if t.ActualAllow {
				v.Expected, v.Actual = "deny", "allow"
			}
			break
		}
		p.Tests = viewTests(tests)
	}
	if revision != nil {
		p.CheckedRevision = decimal(*revision)
	}
	p.Errors = []policyIssueView{v}
	return p
}

func readPolicyBody(req *request) ([]byte, error) {
	if len(req.r.Header.Values("Content-Encoding")) != 0 {
		return nil, errMediaType
	}
	if err := checkMediaType(req); err != nil {
		return nil, err
	}
	return readBody(req, policy.MaxBytes)
}

// enterPolicyCheck takes a place for the work on a policy that was read. A wrong
// form is refused here, so that it never costs a transaction.
func (a *API) enterPolicyCheck(raw []byte) (leave func(), err error) {
	select {
	case a.policyChecks <- struct{}{}:
	default:
		return nil, &auth.LimitedError{RetryAfter: overloadWait}
	}
	leave = func() { <-a.policyChecks }
	if _, err := policy.Parse(raw); err != nil {
		leave()
		var e *policy.Error
		if errors.As(err, &e) {
			return nil, policyProblem(store.PolicyIssue{Code: string(e.Code), Pointer: e.Pointer, Offset: e.Offset}, nil, nil)
		}
		return nil, errTooLarge
	}
	return leave, nil
}

func (a *API) getPolicy(req *request) error {
	id, err := pathID(req, "net")
	if err != nil {
		return err
	}
	p, err := a.view(req, store.Access{NetworkID: &id}).ReadPolicy(req.r.Context(), id, a.now())
	if err != nil {
		return err
	}
	return writePolicy(req, p)
}

func (a *API) validatePolicy(req *request) error {
	n, err := a.loadNetwork(req)
	if err != nil {
		return err
	}
	raw, err := readPolicyBody(req)
	if err != nil {
		return err
	}
	leave, err := a.enterPolicyCheck(raw)
	if err != nil {
		return err
	}
	defer leave()
	c, err := a.view(req, store.Access{NetworkID: &n.NetworkID}).CheckPolicy(req.r.Context(), n.NetworkID, raw, a.now())
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, struct {
		Valid                    bool             `json:"valid"`
		CheckedRevision          string           `json:"checkedRevision"`
		Tests                    []policyTestView `json:"tests"`
		NodesWithoutPortFilter   nodeListView     `json:"nodesWithoutPortFilter"`
		NodesWithoutSubnetRoutes nodeListView     `json:"nodesWithoutSubnetRoutes"`
		NodesWithoutExitNodes    nodeListView     `json:"nodesWithoutExitNodes"`
	}{true, decimal(c.Revision), viewTests(c.Tests), viewNodeList(c.UnfilteredNodes), viewNodeList(c.UnroutedNodes), viewNodeList(c.ExitlessNodes)})
	return nil
}

func (a *API) replacePolicy(req *request) error {
	n, err := a.loadNetwork(req)
	if err != nil {
		return err
	}
	tag, err := expect(req, store.PolicyTag(n.NetworkID, n.PolicyRevision))
	if err != nil {
		return err
	}
	raw, err := readPolicyBody(req)
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	leave, err := a.enterPolicyCheck(raw)
	if err != nil {
		return err
	}
	defer leave()
	user := req.principal.User.UserID
	p, err := a.view(req, store.Access{NetworkID: &n.NetworkID, Policy: true, IfMatch: tag}).PublishPolicy(req.r.Context(), store.PublishPolicyParams{
		NetworkID: n.NetworkID, DocumentID: id, Document: raw, UserID: user, Actor: auth.Actor(user), NowUnix: a.now(),
	})
	if err != nil {
		return err
	}
	return writePolicy(req, p)
}

type policyVersionView struct {
	DocumentID    string `json:"documentId"`
	Revision      string `json:"revision"`
	SchemaVersion int    `json:"schemaVersion"`
	CreatedBy     string `json:"createdBy"`
	CreatedAt     string `json:"createdAt"`
	Origin        string `json:"origin"`
	Current       bool   `json:"current"`
}

func viewPolicyVersion(v *store.PolicyVersion) policyVersionView {
	return policyVersionView{
		DocumentID: v.DocumentID.String(), Revision: decimal(v.Revision), SchemaVersion: v.SchemaVersion,
		CreatedBy: v.CreatedBy.String(), CreatedAt: timestamp(v.CreatedAt), Origin: v.Origin, Current: v.Current,
	}
}

func (a *API) listPolicyVersions(req *request) error {
	id, err := pathID(req, "net")
	if err != nil {
		return err
	}
	q, err := a.query(req, false)
	if err != nil {
		return err
	}
	page, err := a.view(req, store.Access{NetworkID: &id}).ListPolicyVersions(req.r.Context(), id, q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, viewPolicyVersion)
}
