package httpapi_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zed378/zedhub/internal/controller/httpapi"
)

type disconnectedPeer struct {
	*httptest.ResponseRecorder
	writes int
}

func (w *disconnectedPeer) Write(p []byte) (int, error) {
	w.writes++
	return len(p) / 2, io.ErrClosedPipe
}

func TestDeniedRequestStopsWritingOnDisconnect(t *testing.T) {
	peer := &disconnectedPeer{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/networks", nil)
	httpapi.NewHandler().ServeHTTP(peer, r)
	if peer.Code != http.StatusForbidden || peer.writes != 1 {
		t.Fatalf("status=%d writes=%d, want 403 and one write", peer.Code, peer.writes)
	}
}
