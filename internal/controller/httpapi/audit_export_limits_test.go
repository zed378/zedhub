package httpapi_test

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

type auditExportSeed struct {
	first, step, count int
	at                 int64
}

func (f *fixture) seedAuditExport(network string, seeds ...auditExportSeed) {
	f.t.Helper()
	id, err := store.ParseID(network)
	if err != nil {
		f.t.Fatal(err)
	}
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(f.t.Context(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// PG-57(d): one transaction avoids a durable write for each of the 50,000 rows.
	for _, seed := range seeds {
		result, err := tx.ExecContext(f.t.Context(), `
			WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
			INSERT INTO audit_events
				(event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at)
			SELECT CAST(printf('%016d', ? + i * ?) AS BLOB), ?, 'test:audit-export-limits',
				'node.disable', 'node', NULL, 'success', '{}', ? FROM n`,
			seed.count, seed.first, seed.step, id[:], seed.at)
		if err != nil {
			f.t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != int64(seed.count) {
			f.t.Fatalf("inserted %d audit events, want %d: %v", n, seed.count, err)
		}
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
}

func auditExportID(n int) string {
	return store.ID([]byte(fmt.Sprintf("%016d", n))).String()
}

func readLimitedAuditExport(t *testing.T, rec *httptest.ResponseRecorder, count int, truncated bool) ([]string, string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/x-ndjson" {
		t.Fatalf("export Content-Type = %q", got)
	}
	if !bytes.HasSuffix(rec.Body.Bytes(), []byte("\n")) {
		t.Fatal("export ends with an incomplete line")
	}
	var ids []string
	var cursor string
	ended := false
	scanner := bufio.NewScanner(rec.Body)
	for scanner.Scan() {
		if ended {
			t.Fatal("export has a line after the completion record")
		}
		var line struct {
			EventID    string `json:"eventId"`
			End        bool   `json:"end"`
			Truncated  *bool  `json:"truncated"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			t.Fatalf("export line %d is invalid JSON: %v", len(ids)+1, err)
		}
		if line.End {
			if line.EventID != "" || line.Truncated == nil || *line.Truncated != truncated || (line.NextCursor != "") != truncated {
				t.Fatalf("completion record = %s, want truncated=%t and a cursor only when truncated", scanner.Bytes(), truncated)
			}
			ended, cursor = true, line.NextCursor
			continue
		}
		if line.EventID == "" || line.Truncated != nil || line.NextCursor != "" {
			t.Fatalf("invalid event line %d", len(ids)+1)
		}
		ids = append(ids, line.EventID)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if !ended {
		t.Fatal("export connection ended without a completion record")
	}
	if len(ids) != count {
		t.Fatalf("export has %d events, want %d", len(ids), count)
	}
	return ids, cursor
}

func wantAuditExportSequence(t *testing.T, ids []string, first, step int) {
	t.Helper()
	for i, id := range ids {
		if want := auditExportID(first + i*step); id != want {
			t.Fatalf("event %d = %s, want %s (gap, repeat or wrong order)", i+1, id, want)
		}
	}
}

func TestAuditAPI_ExportRowLimit(t *testing.T) {
	synctest.Test(t, testExportRowLimit)
}

// The clock of the bubble stands still while the export works, so that a slow
// machine reaches the row limit before the limit of 8 s (ADR-210).
func testExportRowLimit(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	network := f.network(owner, "export-limit", "100.64.0.0/16")
	f.seedAuditExport(network, auditExportSeed{first: 2, step: 2, count: 50_003, at: f.now.Unix()})
	path := auditPath + "?format=ndjson&networkId=" + network + "&actor=test:audit-export-limits&order=desc"

	first, cursor := readLimitedAuditExport(t, owner.serve(httptest.NewRecorder(), path), 50_000, true)
	wantAuditExportSequence(t, first, 100_006, -2)
	resume := path + "&cursor=" + url.QueryEscape(cursor)
	rest, _ := readLimitedAuditExport(t, owner.serve(httptest.NewRecorder(), resume), 3, false)
	wantAuditExportSequence(t, rest, 6, -2)
	// ADR-210: a cursor sees later positions, including new ties, but not a new head.
	f.seedAuditExport(network,
		auditExportSeed{first: 5, step: 2, count: 2, at: f.now.Unix()},
		auditExportSeed{first: 1, count: 1, at: f.now.Unix() - 1},
		auditExportSeed{first: 3, count: 1, at: f.now.Unix() + 1},
	)
	rest, _ = readLimitedAuditExport(t, owner.serve(httptest.NewRecorder(), resume), 6, false)
	want := []string{auditExportID(7), auditExportID(6), auditExportID(5), auditExportID(4), auditExportID(2), auditExportID(1)}
	if !slices.Equal(rest, want) {
		t.Fatalf("resumed events = %v, want %v", rest, want)
	}
}

func TestAuditAPI_ExportOneRowBelowLimit(t *testing.T) {
	synctest.Test(t, testExportOneRowBelowLimit)
}

func testExportOneRowBelowLimit(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	network := f.network(owner, "export-below-limit", "100.64.0.0/16")
	f.seedAuditExport(network, auditExportSeed{first: 1, step: 1, count: 49_999, at: f.now.Unix()})
	path := auditPath + "?format=ndjson&networkId=" + network + "&actor=test:audit-export-limits&order=asc"
	ids, _ := readLimitedAuditExport(t, owner.serve(httptest.NewRecorder(), path), 49_999, false)
	wantAuditExportSequence(t, ids, 1, 1)
}

type auditExportClockWriter struct {
	*httptest.ResponseRecorder
	flushes int
}

func (w *auditExportClockWriter) Flush() {
	w.ResponseRecorder.Flush()
	w.flushes++
	// ADR-210: check just before and exactly at 8 s without wall-clock sleeps.
	switch w.flushes {
	case 1:
		time.Sleep(7 * time.Second)
	case 2:
		time.Sleep(time.Second)
	}
}

func TestAuditAPI_ExportTimeLimit(t *testing.T) {
	for _, order := range []string{"asc", "desc"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.addUser("boss", ownerGrant)
				owner, _, _ := f.enroll("boss")
				network := f.network(owner, "export-time-limit", "100.64.0.0/16")
				f.seedAuditExport(network, auditExportSeed{first: 1, step: 1, count: 1_001, at: f.now.Unix()})
				path := auditPath + "?format=ndjson&networkId=" + network + "&actor=test:audit-export-limits&order=" + order
				w := &auditExportClockWriter{ResponseRecorder: httptest.NewRecorder()}
				started := time.Now()
				owner.serveTo(w, path)
				if elapsed := time.Since(started); elapsed != 8*time.Second {
					t.Fatalf("export ended after %s, want 8s", elapsed)
				}
				first, cursor := readLimitedAuditExport(t, w.ResponseRecorder, 600, true)
				rest, _ := readLimitedAuditExport(t, owner.serve(httptest.NewRecorder(), path+"&cursor="+url.QueryEscape(cursor)), 401, false)
				start, step := 1, 1
				if order == "desc" {
					start, step = 1_001, -1
				}
				wantAuditExportSequence(t, append(first, rest...), start, step)
			})
		})
	}
}
