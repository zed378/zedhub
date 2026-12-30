package httpapi

import (
	"net/http"

	"github.com/zed378/zedhub/internal/controller/store"
)

type tagView struct {
	TagID     string `json:"tagId"`
	NetworkID string `json:"networkId"`
	Name      string `json:"name"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

func viewTag(t *store.NodeTag) tagView {
	return tagView{
		TagID: t.TagID.String(), NetworkID: t.NetworkID.String(), Name: t.Name,
		CreatedAt: timestamp(t.CreatedAt), UpdatedAt: timestamp(t.UpdatedAt),
	}
}

func writeTag(req *request, status int, t *store.NodeTag) error {
	req.w.Header().Set("ETag", etag(t.Tag()))
	writeJSON(req.w, status, viewTag(t))
	return nil
}

func idStrings(ids []store.ID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}

func parseTagIDs(raw []string) ([]store.ID, error) {
	if len(raw) > store.MaxTagsPerNode {
		return nil, errBadRequest
	}
	out := make([]store.ID, 0, len(raw))
	for _, s := range raw {
		id, err := parseID(s, errBadRequest)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// nodeFilter reads the filters of the node list (ADR-199). A tag or an account
// that does not exist gives an empty list.
func nodeFilter(q listQuery) (store.NodeFilter, error) {
	var f store.NodeFilter
	if s, ok := q.filters["state"]; ok {
		f.State = store.NodeState(s)
		if !f.State.IsValid() {
			return f, errBadQuery
		}
	}
	for name, to := range map[string]**store.ID{"tag": &f.TagID, "user": &f.OwnerID} {
		if s, ok := q.filters[name]; ok {
			id, err := parseID(s, errBadQuery)
			if err != nil {
				return f, err
			}
			*to = &id
		}
	}
	return f, nil
}

func (a *API) setNodeTags(req *request, at store.Access, raw []string) error {
	ids, err := parseTagIDs(raw)
	if err != nil {
		return err
	}
	n, err := a.view(req, at).SetNodeTags(req.r.Context(), store.SetNodeTagsParams{
		NetworkID: *at.NetworkID, NodeID: *at.NodeID, TagIDs: ids, NowUnix: a.now(),
		Audit: a.audit(req, store.AuditActionNodeTagsSet, "node", *at.NodeID, nil),
	})
	if err != nil {
		return err
	}
	return a.writeNode(req, n)
}

// listTags is not paged: a network has at most store.MaxTagsPerNetwork tags.
func (a *API) listTags(req *request) error {
	id, err := pathID(req, "net")
	if err != nil {
		return err
	}
	tags, err := a.view(req, store.Access{NetworkID: &id}).ListTags(req.r.Context(), id)
	if err != nil {
		return err
	}
	return writeList(a, req, listQuery{}, &store.Page[store.NodeTag]{Items: tags}, viewTag)
}

func (a *API) createTag(req *request) error {
	net, err := pathID(req, "net")
	if err != nil {
		return err
	}
	// The network comes first, so that a hidden one never shows in the answer
	// to a bad body.
	if _, err := a.view(req, store.Access{NetworkID: &net}).ListTags(req.r.Context(), net); err != nil {
		return err
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	if err := store.ValidateTagName(in.Name); err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	replay, err := once(req, id)
	if err != nil {
		return err
	}
	t, err := a.view(req, store.Access{NetworkID: &net, Replay: replay}).CreateTag(req.r.Context(), store.CreateTagParams{
		TagID: id, NetworkID: net, Name: in.Name, NowUnix: a.now(), Audit: a.audit(req, store.AuditActionTagCreate, "tag", id, nil),
	})
	if earlier, ok := replayOf(err); ok {
		t, err = a.view(req, store.Access{NetworkID: &net}).GetTag(req.r.Context(), net, earlier)
	}
	if err != nil {
		return err
	}
	return writeTag(req, http.StatusCreated, t)
}

// loadTag reads the tag of the path and the access that a change of it needs.
func (a *API) loadTag(req *request) (*store.NodeTag, store.Access, error) {
	var at store.Access
	net, err := pathID(req, "net")
	if err != nil {
		return nil, at, err
	}
	// The right comes before the tag ID, so that a malformed ID and a missing
	// tag give the same answer to every caller.
	repo := a.view(req, store.Access{NetworkID: &net})
	id, err := pathID(req, "tag")
	if err != nil {
		if _, denied := repo.ListTags(req.r.Context(), net); denied != nil {
			err = denied
		}
		return nil, at, err
	}
	t, err := repo.GetTag(req.r.Context(), net, id)
	return t, store.Access{NetworkID: &net, TagID: &id}, err
}

func (a *API) getTag(req *request) error {
	t, _, err := a.loadTag(req)
	if err != nil {
		return err
	}
	return writeTag(req, http.StatusOK, t)
}

func (a *API) renameTag(req *request) error {
	t, at, err := a.loadTag(req)
	if err != nil {
		return err
	}
	if at.IfMatch, err = expect(req, t.Tag()); err != nil {
		return err
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(req, maxManagementBody, &in); err != nil {
		return err
	}
	if in.Name != t.Name {
		t, err = a.view(req, at).RenameTag(req.r.Context(), store.RenameTagParams{
			NetworkID: t.NetworkID, TagID: t.TagID, Name: in.Name, NowUnix: a.now(), Audit: a.audit(req, store.AuditActionTagRename, "tag", t.TagID, nil),
		})
		if err != nil {
			return err
		}
	}
	return writeTag(req, http.StatusOK, t)
}

func (a *API) deleteTag(req *request) error {
	t, at, err := a.loadTag(req)
	if err != nil {
		return err
	}
	if at.IfMatch, err = expect(req, t.Tag()); err != nil {
		return err
	}
	if err := noBody(req); err != nil {
		return err
	}
	if err := a.view(req, at).DeleteTag(req.r.Context(), store.DeleteTagParams{
		NetworkID: t.NetworkID, TagID: t.TagID, NowUnix: a.now(), Audit: a.audit(req, store.AuditActionTagDelete, "tag", t.TagID, nil),
	}); err != nil {
		return err
	}
	req.w.WriteHeader(http.StatusNoContent)
	return nil
}
