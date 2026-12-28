package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

// Limits of one export (initial values, ADR-210). An export that stops early
// ends with a cursor, so a caller can go on from there.
const (
	maxExports       = 2
	exportDuration   = 8 * time.Second // inside readTimeout, with time for the last line
	exportCost       = 20              // reads, so at most six exports a minute
	maxAuditFilter   = 128
	exportEvent      = "audit_events_export"
	exportMediaType  = "application/x-ndjson"
	exportAttachment = `attachment; filename="zedhub-audit-events.ndjson"`
)

// maxExportRows is a variable only for tests (initial value). It is a multiple of
// store.MaxPageLimit, because an export ends only between two pages.
var maxExportRows = 50_000

type auditEventView struct {
	EventID    string         `json:"eventId"`
	NetworkID  *string        `json:"networkId"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	TargetType string         `json:"targetType"`
	TargetID   *string        `json:"targetId"`
	Outcome    string         `json:"outcome"`
	Metadata   map[string]any `json:"metadata"`
	OccurredAt string         `json:"occurredAt"`
}

func viewAuditEvent(e *store.AuditEvent) auditEventView {
	v := auditEventView{
		EventID: e.EventID.String(), Actor: e.Actor, Action: e.Action, TargetType: e.TargetType, Outcome: e.Outcome,
		Metadata: store.AuditMetadata(e.Action, e.MetadataJSON), OccurredAt: timestamp(e.OccurredAt),
	}
	if e.NetworkID != nil {
		s := e.NetworkID.String()
		v.NetworkID = &s
	}
	if len(e.TargetID) == len(store.ID{}) {
		s := store.ID(e.TargetID).String()
		v.TargetID = &s
	}
	return v
}

// auditQuery reads the filters of the audit list. export asks for NDJSON.
func (a *API) auditQuery(req *request) (page listQuery, q store.AuditQuery, export bool, err error) {
	page, err = a.query(req, true, "scope", "actor", "action", "targetType", "targetId", "from", "to", "order", "format")
	if err != nil {
		return page, q, false, err
	}
	q.NetworkID, q.Page = page.networkID, page.page
	for name, v := range page.filters {
		ok := true
		switch name {
		case "scope":
			q.Global, ok = true, v == "global" && q.NetworkID == nil
		case "actor":
			q.Actor, ok = v, plainFilter(v)
		case "targetType":
			q.TargetType, ok = v, plainFilter(v)
		case "action":
			q.Action, ok = v, store.IsAuditAction(v)
		case "targetId":
			id, err := parseID(v, errBadQuery)
			q.TargetID, ok = &id, err == nil
		case "from":
			q.From, ok = parseSecond(v)
		case "to":
			q.To, ok = parseSecond(v)
		case "order":
			q.OldestFirst, ok = v == "asc", v == "asc" || v == "desc"
		case "format":
			// An export has its own limit.
			export, ok = v == "ndjson", v == "json" || (v == "ndjson" && q.Page.Limit == 0)
		}
		if !ok {
			return page, q, false, errBadQuery
		}
	}
	if q.From != nil && q.To != nil && *q.From >= *q.To {
		return page, q, false, errBadQuery
	}
	return page, q, export, nil
}

func plainFilter(s string) bool {
	if len(s) > maxAuditFilter {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// parseSecond takes only the form that the API itself writes.
func parseSecond(s string) (*int64, bool) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || timestamp(t.Unix()) != s {
		return nil, false
	}
	unix := t.Unix()
	return &unix, true
}

func (a *API) listAuditEvents(req *request) error {
	page, q, export, err := a.auditQuery(req)
	if err != nil {
		return err
	}
	if export {
		return a.exportAuditEvents(req, page, q)
	}
	events, err := a.view(req, store.Access{AnyNetwork: true}).QueryAuditEvents(req.r.Context(), q)
	if err != nil {
		return err
	}
	return writeList(a, req, page, events, viewAuditEvent)
}

// exportEnd is the last line of an export. A file without it is not complete.
// It is in the body because a browser cannot read HTTP trailers.
type exportEnd struct {
	End        bool   `json:"end"`
	Truncated  bool   `json:"truncated"`
	NextCursor string `json:"nextCursor,omitempty"`
}

func (a *API) exportAuditEvents(req *request, page listQuery, q store.AuditQuery) error {
	user := req.principal.User.UserID
	// Someone who may not read events must not take the place of another.
	if !req.principal.CanAnywhere(store.PermAuditRead) {
		return store.ErrForbidden
	}
	leave, ok := a.exports.enter(user)
	if !ok {
		return &auth.LimitedError{RetryAfter: exportDuration}
	}
	defer leave()
	// The request itself already paid for one read.
	if err := a.load.charge(req.caller(), http.MethodGet, exportCost-1); err != nil {
		return err
	}
	stop := time.Now().Add(exportDuration)
	view := a.view(req, store.Access{AnyNetwork: true})
	q.Page.Limit = store.MaxPageLimit
	events, err := view.QueryAuditEvents(req.r.Context(), q)
	if err != nil {
		return err
	}
	h := req.w.Header()
	h.Set("Content-Type", exportMediaType)
	h.Set("Content-Disposition", exportAttachment)
	req.w.WriteHeader(http.StatusOK)

	// From here on an error can only end the body without its last line.
	rc := http.NewResponseController(req.w)
	for rows := 0; ; {
		var out bytes.Buffer
		lines := json.NewEncoder(&out)
		for i := range events.Items {
			if err := lines.Encode(viewAuditEvent(&events.Items[i])); err != nil {
				a.events.emit(exportEvent, "failure", true)
				return nil
			}
		}
		rows += len(events.Items)
		end := exportEnd{End: true}
		done := events.NextCursor == ""
		if !done && (rows >= maxExportRows || !time.Now().Before(stop)) {
			done, end.Truncated = true, true
			end.NextCursor = events.NextCursor + "." + a.cursorMAC(page.scope, events.NextCursor)
		}
		if done {
			_ = lines.Encode(end) // Two plain values always marshal.
		}
		if _, err := req.w.Write(out.Bytes()); err != nil {
			a.events.emit(exportEvent, "failure", true)
			return nil
		}
		if done {
			a.events.emit(exportEvent, "success", false)
			return nil
		}
		_ = rc.Flush()
		q.Page.Cursor = events.NextCursor
		if events, err = view.QueryAuditEvents(req.r.Context(), q); err != nil {
			a.events.emit(exportEvent, "failure", true)
			return nil
		}
	}
}

// exportSlots lets few exports run at once, and one for each user, because each
// holds a request slot for seconds (AB-04).
type exportSlots struct {
	mu    sync.Mutex
	users map[store.ID]struct{}
}

func (s *exportSlots) enter(user store.ID) (leave func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.users[user]; busy || len(s.users) >= maxExports {
		return nil, false
	}
	if s.users == nil {
		s.users = map[store.ID]struct{}{}
	}
	s.users[user] = struct{}{}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.users, user)
	}, true
}
