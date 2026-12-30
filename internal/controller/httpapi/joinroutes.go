package httpapi

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/joincode"
	"github.com/zed378/zedhub/internal/strictjson"
)

type joinLookupView struct {
	RequestID          string `json:"requestId"`
	NetworkID          string `json:"networkId"`
	NetworkName        string `json:"networkName"`
	Purpose            string `json:"purpose"`
	SuggestedName      string `json:"suggestedName"`
	MachineFingerprint string `json:"machineFingerprint"`
	CreatedAt          string `json:"createdAt"`
	ExpiresAt          string `json:"expiresAt"`
}

type pendingNodeView struct {
	RequestID          string  `json:"requestId"`
	State              string  `json:"state"`
	Purpose            string  `json:"purpose"`
	SuggestedName      string  `json:"suggestedName"`
	MachineFingerprint string  `json:"machineFingerprint"`
	ConfirmedByUserID  *string `json:"confirmedByUserId"`
	PreAuthKeyID       *string `json:"preAuthKeyId"`
	CreatedAt          string  `json:"createdAt"`
	ExpiresAt          string  `json:"expiresAt"`
}

type joinOutcomeView struct {
	RequestID string `json:"requestId"`
	NetworkID string `json:"networkId"`
	State     string `json:"state"`
	Outcome   string `json:"outcome,omitempty"`
	ClosedAt  string `json:"closedAt,omitempty"`
}

func viewPendingNode(jr *store.JoinRequest) pendingNodeView {
	v := pendingNodeView{
		RequestID:          jr.RequestID.String(),
		State:              "pending",
		Purpose:            string(jr.Purpose),
		SuggestedName:      jr.SuggestedName,
		MachineFingerprint: joincode.Fingerprint(jr.MachinePubKey),
		CreatedAt:          timestamp(jr.CreatedAt),
		ExpiresAt:          timestamp(jr.ExpiresAt),
	}
	if jr.ConfirmedByUserID != nil {
		id := jr.ConfirmedByUserID.String()
		v.ConfirmedByUserID = &id
	}
	if jr.CredentialID != nil {
		id := jr.CredentialID.String()
		v.PreAuthKeyID = &id
	}
	return v
}

func viewClosedJoinRequest(jr *store.JoinRequest) joinOutcomeView {
	v := joinOutcomeView{
		RequestID: jr.RequestID.String(),
		NetworkID: jr.NetworkID.String(),
		State:     string(jr.State),
	}
	if jr.Outcome != nil {
		v.Outcome = string(*jr.Outcome)
	}
	if jr.ClosedAt != nil {
		v.ClosedAt = timestamp(*jr.ClosedAt)
	}
	return v
}

// lookupCode maps malformed, unknown, expired, and unpermitted codes to the
// same 404 problem so callers cannot probe which codes exist (ADR-206, AB-01).
func (a *API) lookupCode(req *request, raw string) ([32]byte, *store.JoinRequest, error) {
	code, err := joincode.Parse(raw)
	if err != nil {
		return [32]byte{}, nil, errNotFound
	}
	pep, _ := a.cfg.Pepper.Bytes()
	defer clear(pep[:])
	mac := joincode.MAC(pep, code)
	jr, err := a.cfg.Repo.FindJoinRequestByCode(req.r.Context(), mac, req.principal.User.UserID, a.now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return [32]byte{}, nil, errNotFound
		}
		return [32]byte{}, nil, err
	}
	return mac, jr, nil
}

func (a *API) checkJoinLimit(req *request) error {
	if wait, ok := a.joinLimit.AllowAccount(req.principal.User.UserID.String()); !ok {
		return &auth.LimitedError{RetryAfter: wait}
	}
	return nil
}

func (a *API) lookupJoinRequest(req *request) error {
	if err := a.checkJoinLimit(req); err != nil {
		return err
	}
	var in struct {
		UserCode string `json:"userCode"`
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	_, jr, err := a.lookupCode(req, in.UserCode)
	if err != nil {
		return err
	}
	net, err := a.cfg.Repo.GetNetwork(req.r.Context(), jr.NetworkID)
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, joinLookupView{
		RequestID:          jr.RequestID.String(),
		NetworkID:          jr.NetworkID.String(),
		NetworkName:        net.Name,
		Purpose:            string(jr.Purpose),
		SuggestedName:      jr.SuggestedName,
		MachineFingerprint: joincode.Fingerprint(jr.MachinePubKey),
		CreatedAt:          timestamp(jr.CreatedAt),
		ExpiresAt:          timestamp(jr.ExpiresAt),
	})
	return nil
}

func (a *API) confirmJoinRequest(req *request) error {
	if err := a.checkJoinLimit(req); err != nil {
		return err
	}
	var in struct {
		UserCode           string `json:"userCode"`
		MachineFingerprint string `json:"machineFingerprint"`
	}
	if err := decode(req, maxAuthBody, &in); err != nil {
		return err
	}
	mac, jr, err := a.lookupCode(req, in.UserCode)
	if err != nil {
		return err
	}
	want := joincode.Fingerprint(jr.MachinePubKey)
	if subtle.ConstantTimeCompare([]byte(want), []byte(in.MachineFingerprint)) != 1 {
		return errFingerprintMismatch
	}
	res, err := a.cfg.Repo.ConfirmJoinRequest(req.r.Context(), store.ConfirmJoinRequestParams{
		CodeHMAC:      mac,
		MachinePubKey: jr.MachinePubKey,
		UserID:        req.principal.User.UserID,
		AllocateIPs:   ipam.AllocateLowestFree,
		NowUnix:       a.now(),
		Audit:         a.audit(req, store.AuditActionJoinConfirm, "join_request", jr.RequestID, nil),
	})
	if err != nil {
		if errors.Is(err, store.ErrPrecondition) {
			return errFingerprintMismatch
		}
		return err
	}
	if res.Node != nil {
		writeJSON(req.w, http.StatusOK, struct {
			State     string `json:"state"`
			NodeID    string `json:"nodeId"`
			NetworkID string `json:"networkId"`
		}{string(res.Node.Node.State), res.Node.Node.NodeID.String(), res.Node.Node.NetworkID.String()})
		return nil
	}
	writeJSON(req.w, http.StatusOK, struct {
		State     string `json:"state"`
		RequestID string `json:"requestId"`
		NetworkID string `json:"networkId"`
		ExpiresAt string `json:"expiresAt"`
	}{"awaitingApproval", res.Request.RequestID.String(), res.Request.NetworkID.String(), timestamp(res.Request.ExpiresAt)})
	return nil
}

func (a *API) listPendingNodes(req *request, netID store.ID, q listQuery) error {
	if _, hasTag := q.filters["tag"]; hasTag {
		return errBadQuery
	}
	if _, hasUser := q.filters["user"]; hasUser {
		return errBadQuery
	}
	page, err := a.view(req, store.Access{NetworkID: &netID}).ListJoinRequests(req.r.Context(), netID, q.page)
	if err != nil {
		return err
	}
	return writeList(a, req, q, page, viewPendingNode)
}

func readOptionalTagIDs(req *request) ([]store.ID, error) {
	raw, err := readBody(req, maxManagementBody)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	if err := checkMediaType(req); err != nil {
		return nil, err
	}
	if strictjson.Check(raw) != nil {
		return nil, errBadRequest
	}
	var in struct {
		TagIDs opt[[]string] `json:"tagIds"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || in.TagIDs.Null {
		return nil, errBadRequest
	}
	if !in.TagIDs.Set {
		return nil, nil
	}
	return parseTagIDs(in.TagIDs.V)
}

func (a *API) approveJoinRequest(req *request) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	plain := store.Access{NetworkID: &netID}
	// Check network access and node:approve before inspecting the request ID or body.
	if _, err := a.view(req, plain).GetNetwork(req.r.Context(), netID); err != nil {
		return err
	}
	reqID, err := pathID(req, "node")
	if err != nil {
		return err
	}
	tagIDs, err := readOptionalTagIDs(req)
	if err != nil {
		return err
	}
	at := plain
	var meta map[string]any
	if len(tagIDs) > 0 {
		at.Also = []store.Permission{store.PermNodeTag}
		meta = map[string]any{"tagIds": idStrings(tagIDs)}
	}
	if at.Replay, err = once(req, reqID); err != nil {
		return err
	}
	res, err := a.view(req, at).ApproveJoinRequest(req.r.Context(), store.ApproveJoinRequestParams{
		NetworkID:   netID,
		RequestID:   reqID,
		TagIDs:      tagIDs,
		AllocateIPs: ipam.AllocateLowestFree,
		NowUnix:     a.now(),
		Audit:       a.audit(req, store.AuditActionJoinApprove, "join_request", reqID, meta),
	})
	if earlier, ok := replayOf(err); ok {
		jr, gErr := a.view(req, plain).GetJoinRequest(req.r.Context(), netID, earlier)
		if gErr != nil {
			return gErr
		}
		if jr.Outcome != nil && *jr.Outcome == store.JoinOutcomeApproved {
			nodeID := earlier
			if jr.Purpose == store.JoinPurposeReauth && jr.NodeID != nil {
				nodeID = *jr.NodeID
			}
			if n, nErr := a.view(req, plain).GetNode(req.r.Context(), netID, nodeID); nErr == nil {
				return a.writeNode(req, n)
			}
		}
		writeJSON(req.w, http.StatusOK, viewClosedJoinRequest(jr))
		return nil
	}
	if err != nil {
		return err
	}
	return a.writeNode(req, res.Node)
}

func (a *API) rejectJoinRequest(req *request) error {
	netID, err := pathID(req, "net")
	if err != nil {
		return err
	}
	plain := store.Access{NetworkID: &netID}
	if _, err := a.view(req, plain).GetNetwork(req.r.Context(), netID); err != nil {
		return err
	}
	reqID, err := pathID(req, "node")
	if err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	at := plain
	if at.Replay, err = once(req, reqID); err != nil {
		return err
	}
	jr, err := a.view(req, at).RejectJoinRequest(req.r.Context(), store.RejectJoinRequestParams{
		NetworkID: netID,
		RequestID: reqID,
		NowUnix:   a.now(),
		Audit:     a.audit(req, store.AuditActionJoinReject, "join_request", reqID, nil),
	})
	if earlier, ok := replayOf(err); ok {
		jr, err = a.view(req, plain).GetJoinRequest(req.r.Context(), netID, earlier)
	}
	if err != nil {
		return err
	}
	writeJSON(req.w, http.StatusOK, viewClosedJoinRequest(jr))
	return nil
}
