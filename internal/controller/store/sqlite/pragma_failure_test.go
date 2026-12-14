package sqlite

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

type pragmaFailureConn struct {
	driver.Conn
	readErr error
	writes  int
	closed  bool
}

func (c *pragmaFailureConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &pragmaFailureRows{conn: c}, nil
}

func (c *pragmaFailureConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	c.writes++
	return nil, errors.New("unexpected write")
}

type pragmaFailureRows struct{ conn *pragmaFailureConn }

func (*pragmaFailureRows) Columns() []string           { return []string{"pragma"} }
func (r *pragmaFailureRows) Next([]driver.Value) error { return r.conn.readErr }
func (r *pragmaFailureRows) Close() error {
	r.conn.closed = true
	return nil
}

func TestPragmaReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		read error
		want error
	}{
		{"canceled", context.Canceled, context.Canceled},
		{"deadline", context.DeadlineExceeded, context.DeadlineExceeded},
		{"short read", io.ErrUnexpectedEOF, store.ErrStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &pragmaFailureConn{readErr: tc.read}
			err := verifyIntPragma(t.Context(), c, "PRAGMA foreign_keys", 1)
			if !errors.Is(mapSQLiteError("open sqlite", err), tc.want) || !c.closed {
				t.Errorf("integer check = %v, closed = %t, want %v and closed", err, c.closed, tc.want)
			}
			c.closed = false
			err = ensureWALMode(t.Context(), c)
			if !errors.Is(mapSQLiteError("open sqlite", err), tc.want) || !c.closed || c.writes != 0 {
				t.Errorf("WAL check = %v, closed = %t, writes = %d, want %v, closed and no writes", err, c.closed, c.writes, tc.want)
			}
		})
	}
}
