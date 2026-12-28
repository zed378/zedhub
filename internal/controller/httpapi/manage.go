package httpapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	maxManagementBody = 16 << 10 // initial value
	maxIdempotencyKey = 128      // initial value
	cursorMACLen      = 16
	etagLen           = 45 // a quoted SHA-256 in unpadded base64url
)

// view returns the storage as this caller may use it. Handlers of AccessRole
// routes must not use the repository in any other way.
func (a *API) view(req *request, access store.Access) store.Repository {
	access.Permission = req.route.perm
	if req.apiToken != nil {
		access.Token = req.apiToken
	} else {
		access.SessionHash = req.token.Hash()
	}
	return a.cfg.Repo.Authorized(access, a.cfg.Now)
}

func (a *API) now() int64 { return a.cfg.Now().Unix() }

// audit names the caller by ID. Metadata holds only fixed fields, never the
// request body (AB-21).
func (a *API) audit(req *request, action, targetType string, target store.ID, meta map[string]any) store.AuditInput {
	body := []byte("{}")
	if len(meta) > 0 {
		body, _ = json.Marshal(meta) // Plain values always marshal.
	}
	return store.AuditInput{
		Actor: auth.Actor(req.principal.User.UserID), Action: action, TargetType: targetType, TargetID: &target,
		Outcome: "success", MetadataJSON: string(body), OccurredAt: a.now(),
	}
}

// pathID reads an ID from the path. A malformed ID names nothing, so it gets
// the answer of a missing object.
func pathID(req *request, name string) (store.ID, error) {
	return parseID(req.r.PathValue(name), errNotFound)
}

func parseID(raw string, invalid error) (store.ID, error) {
	id, err := store.ParseID(raw)
	if err != nil || id.IsZero() {
		return store.ID{}, invalid
	}
	return id, nil
}

func newID() (store.ID, error) {
	id, err := store.NewID()
	if err != nil {
		return store.ID{}, errInternal
	}
	return id, nil
}

func timestamp(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

func optionalTimestamp(unix *int64) *string {
	if unix == nil {
		return nil
	}
	s := timestamp(*unix)
	return &s
}

// readBody reads the whole body and remembers its digest for Idempotency-Key.
func readBody(req *request, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(req.w, req.r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, errTooLarge
		}
		return nil, errBadRequest
	}
	req.bodySum = sha256.Sum256(raw)
	return raw, nil
}

func noBody(req *request) error {
	raw, err := readBody(req, 1)
	if err != nil || len(raw) != 0 {
		return errBadRequest
	}
	return nil
}

// opt tells a field that is missing from one that is null or has a zero value.
type opt[T any] struct {
	Set, Null bool
	V         T
}

func (o *opt[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(b, []byte("null")) {
		o.Null = true
		return nil
	}
	// The strict setting of the outer decoder does not reach this method.
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(&o.V)
}

// apply writes a field that was sent. Null is an error for a required value.
func (o opt[T]) apply(to *T, err *error) {
	switch {
	case o.Null:
		*err = errBadRequest
	case o.Set:
		*to = o.V
	}
}

func etag(t store.Tag) string { return `"` + base64.RawURLEncoding.EncodeToString(t[:]) + `"` }

// ifMatch reads the tag that a change must name. Callers load the object first,
// so a hidden object is never confirmed by a missing header (ADR-198).
func ifMatch(req *request) (*store.Tag, error) {
	values := req.r.Header.Values("If-Match")
	if len(values) == 0 {
		return nil, errNeedMatch
	}
	v := values[0]
	if len(values) != 1 || len(v) != etagLen || v[0] != '"' || v[len(v)-1] != '"' {
		return nil, errBadMatch
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v[1 : len(v)-1])
	if err != nil || len(raw) != len(store.Tag{}) {
		return nil, errBadMatch
	}
	t := store.Tag(raw)
	return &t, nil
}

// expect also refuses an outdated tag right away. The store compares it again
// in the transaction of the change.
func expect(req *request, current store.Tag) (*store.Tag, error) {
	t, err := ifMatch(req)
	if err != nil {
		return nil, err
	}
	if *t != current {
		return nil, store.ErrPrecondition
	}
	return t, nil
}

// once reads the optional Idempotency-Key. target is the object that this
// request makes or changes.
func once(req *request, target store.ID) (*store.Replay, error) {
	values := req.r.Header.Values(replayHeader)
	if len(values) == 0 {
		return nil, nil
	}
	key := values[0]
	if len(values) != 1 || key == "" || len(key) > maxIdempotencyKey {
		return nil, errBadReplayKey
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 || key[i] > 0x7e {
			return nil, errBadReplayKey
		}
	}
	return &store.Replay{
		Route: sha256.Sum256([]byte(req.r.Method + " " + req.r.URL.Path)),
		Key:   sha256.Sum256([]byte(key)), Body: req.bodySum, TargetID: target,
	}, nil
}

// replayOf returns the object of an earlier request with the same key.
func replayOf(err error) (store.ID, bool) {
	var done *store.ReplayedError
	if errors.As(err, &done) {
		return done.TargetID, true
	}
	return store.ID{}, false
}

// listQuery is a checked page request. filter is empty or a network ID.
type listQuery struct {
	page      store.PageRequest
	networkID *store.ID
	// filters holds the filters that only this route has.
	filters map[string]string
	scope   string
}

// query reads limit, cursor, networkId and the filters that the route has. Everything
// else and every repeated value is refused.
func (a *API) query(req *request, byNetwork bool, filters ...string) (listQuery, error) {
	q := listQuery{filters: map[string]string{}}
	values, err := url.ParseQuery(req.r.URL.RawQuery)
	if err != nil {
		return q, errBadQuery
	}
	cursor := ""
	for name, v := range values {
		if len(v) != 1 || v[0] == "" {
			return q, errBadQuery
		}
		switch {
		case name == "limit":
			n, err := strconv.ParseUint(v[0], 10, 31)
			if err != nil || n == 0 {
				return q, errBadQuery
			}
			q.page.Limit = int(n)
		case name == "cursor":
			cursor = v[0]
		case name == "networkId" && byNetwork:
			id, err := parseID(v[0], errBadQuery)
			if err != nil {
				return q, err
			}
			q.networkID = &id
		case slices.Contains(filters, name):
			q.filters[name] = v[0]
		default:
			return q, errBadQuery
		}
	}
	q.scope = req.principal.User.UserID.String() + "\x00" + req.r.URL.Path + "\x00" + values.Get("networkId")
	for _, name := range filters {
		q.scope += "\x00" + values.Get(name)
	}
	if cursor == "" {
		return q, nil
	}
	raw, mac, _ := strings.Cut(cursor, ".")
	if !hmac.Equal([]byte(mac), []byte(a.cursorMAC(q.scope, raw))) {
		return q, errBadQuery
	}
	q.page.Cursor = raw
	return q, nil
}

// cursorMAC ties a cursor to the caller, the path and the filter. The key lives
// as long as the process, so a restart ends open listings.
func (a *API) cursorMAC(scope, raw string) string {
	mac := hmac.New(sha256.New, a.cursorKey[:])
	_, _ = mac.Write([]byte(scope + "\x00" + raw))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:cursorMACLen])
}

func writeList[S, T any](a *API, req *request, q listQuery, page *store.Page[S], convert func(*S) T) error {
	out := struct {
		Items      []T    `json:"items"`
		NextCursor string `json:"nextCursor,omitempty"`
	}{Items: make([]T, 0, len(page.Items))}
	for i := range page.Items {
		out.Items = append(out.Items, convert(&page.Items[i]))
	}
	if page.NextCursor != "" {
		out.NextCursor = page.NextCursor + "." + a.cursorMAC(q.scope, page.NextCursor)
	}
	writeJSON(req.w, http.StatusOK, out)
	return nil
}

func (a *API) health(req *request) error {
	// Any guarded read proves that the database answers.
	if _, err := a.view(req, store.Access{}).GetInstallation(req.r.Context()); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	writeJSON(req.w, http.StatusOK, struct {
		Status   string `json:"status"`
		Database string `json:"database"`
	}{"ok", "ok"})
	return nil
}
