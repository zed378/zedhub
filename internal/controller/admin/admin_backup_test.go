package admin_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/backup"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type backupHost struct {
	t                         *testing.T
	db, dir, recipients, iden string
	opts                      admin.Options
	secret                    string
}

func newBackupHost(t *testing.T) *backupHost {
	t.Helper()
	//lint:ignore SA1019 the age of the supported distributions has no post-quantum keys (PG-67)
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // see above
	if err != nil {
		t.Fatal(err)
	}
	keys := t.TempDir()
	h := &backupHost{
		t: t, db: initTestDB(t), dir: filepath.Join(t.TempDir(), "backups"),
		recipients: filepath.Join(keys, "recipients.txt"), iden: filepath.Join(keys, "identity.txt"),
		opts: testOpts(0), secret: id.String(),
	}
	h.write(h.recipients, "# offline key\n"+id.Recipient().String()+"\n")
	h.write(h.iden, id.String()+"\n")
	h.ok("admin", "bootstrap", "--db", h.db)
	h.ok("admin", "network", "create", "--db", h.db, "--name", "office", "--ipv4-prefix", "100.64.0.0/24")
	return h
}

func (h *backupHost) write(path, text string) {
	h.t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *backupHost) run(args ...string) (int, string) {
	h.t.Helper()
	var out bytes.Buffer
	code := admin.RunWithOptions(h.t.Context(), args, &out, &out, "test", h.opts)
	if strings.Contains(out.String(), h.secret) {
		h.t.Error("AB-21: the identity is in the output")
	}
	return code, out.String()
}

func (h *backupHost) ok(args ...string) string {
	h.t.Helper()
	code, out := h.run(args...)
	if code != admin.ExitOK {
		h.t.Fatalf("%v: exit %d: %s", args[:2], code, out)
	}
	return out
}

func (h *backupHost) backup() string {
	h.t.Helper()
	h.ok("admin", "backup", "--db", h.db, "--backup-dir", h.dir, "--recipients-file", h.recipients)
	files, err := filepath.Glob(filepath.Join(h.dir, "zedhub-*.db.age"))
	if err != nil || len(files) == 0 {
		h.t.Fatalf("no backup: %v", err)
	}
	return files[len(files)-1]
}

func (h *backupHost) restoreArgs(from string, more ...string) []string {
	return append([]string{"admin", "restore", "--db", h.db, "--from", from, "--identity-file", h.iden}, more...)
}

// names lists the files beside the database.
func (h *backupHost) names() string {
	h.t.Helper()
	entries, err := os.ReadDir(filepath.Dir(h.db))
	if err != nil {
		h.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

func (h *backupHost) noPlaintextLeft() {
	h.t.Helper()
	for _, leftover := range []string{"controller.db.backup ", "controller.db.check ", "controller.db.restore", "controller.db.restoring"} {
		if strings.Contains(h.names()+" ", leftover) {
			h.t.Errorf("%q left behind: %s", leftover, h.names())
		}
	}
}

// AB-22: a restored controller has the old networks, and nothing it held before is trusted.
func TestAB22_BackupAndRestoreCommands(t *testing.T) {
	h := newBackupHost(t)
	from := h.backup()
	h.noPlaintextLeft()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("SQLite format")) || bytes.Contains(data, []byte("office")) {
		t.Fatal("AB-22: the backup is readable without the key")
	}

	h.ok("admin", "network", "create", "--db", h.db, "--name", "later", "--ipv4-prefix", "100.64.1.0/24")
	if out := h.ok(h.restoreArgs(from, "--check")...); !strings.Contains(out, "networks=1") || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("check: %s", out)
	}
	h.noPlaintextLeft()
	if out := h.ok("admin", "network", "list", "--db", h.db); !strings.Contains(out, "later") {
		t.Errorf("--check changed the database: %s", out)
	}

	if out := h.ok(h.restoreArgs(from, "--yes")...); !strings.Contains(out, "The restore is complete") || !strings.Contains(out, "relay-key status") {
		t.Errorf("restore: %s", out)
	}
	h.noPlaintextLeft()
	if !strings.Contains(h.names(), "controller.db.before-restore-") {
		t.Errorf("the old database is gone: %s", h.names())
	}
	if out := h.ok("admin", "network", "list", "--db", h.db); strings.Contains(out, "later") || !strings.Contains(out, "office") {
		t.Errorf("wrong state after the restore: %s", out)
	}
}

func TestRestoreOnCleanHostFromStandardInput(t *testing.T) {
	h := newBackupHost(t)
	from := h.backup()
	h.db = filepath.Join(t.TempDir(), "new", "controller.db")
	h.opts.Stdin = strings.NewReader(h.secret + "\n")
	h.ok("admin", "restore", "--db", h.db, "--from", from, "--identity-file", "-", "--yes")
	if out := h.ok("admin", "network", "list", "--db", h.db); !strings.Contains(out, "office") {
		t.Error(out)
	}
}

func TestRestoreRefusals(t *testing.T) {
	h := newBackupHost(t)
	from := h.backup()
	//lint:ignore SA1019 the age of the supported distributions has no post-quantum keys (PG-67)
	other, err := age.GenerateX25519Identity() //nolint:staticcheck // see above
	if err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(t.TempDir(), "other.txt")
	h.write(otherFile, other.String()+"\n")
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	damaged := filepath.Join(t.TempDir(), "damaged.age")
	h.write(damaged, string(data[:len(data)-40]))

	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"no choice":         {h.restoreArgs(from), admin.ExitUsage},
		"two choices":       {h.restoreArgs(from, "--check", "--yes"), admin.ExitUsage},
		"resume with file":  {h.restoreArgs(from, "--resume"), admin.ExitUsage},
		"nothing to resume": {[]string{"admin", "restore", "--db", h.db, "--resume"}, admin.ExitNotFound},
		"no source":         {[]string{"admin", "restore", "--db", h.db, "--yes"}, admin.ExitUsage},
		"missing source":    {h.restoreArgs(from+"x", "--yes"), admin.ExitUsage},
		"wrong identity":    {[]string{"admin", "restore", "--db", h.db, "--from", from, "--identity-file", otherFile, "--yes"}, admin.ExitUsage},
		"damaged":           {h.restoreArgs(damaged, "--yes"), admin.ExitError},
		"bad keep":          {[]string{"admin", "backup", "--db", h.db, "--backup-dir", h.dir, "--recipients-file", h.recipients, "--keep", "0"}, admin.ExitUsage},
		"bad recipients":    {[]string{"admin", "backup", "--db", h.db, "--backup-dir", h.dir, "--recipients-file", h.iden}, admin.ExitUsage},
		"no recipients":     {[]string{"admin", "backup", "--db", h.db, "--backup-dir", h.dir, "--recipients-file", from + "x"}, admin.ExitDenied},
	} {
		if code, out := h.run(c.args...); code != c.code || strings.Contains(out, "operation failed") {
			t.Errorf("%s: exit %d, want %d: %s", name, code, c.code, out)
		}
	}
	h.noPlaintextLeft()
	if out := h.ok("admin", "network", "list", "--db", h.db); !strings.Contains(out, "office") {
		t.Error(out)
	}
}

func TestRestoreWaitsForAStoppedController(t *testing.T) {
	h := newBackupHost(t)
	from := h.backup()
	s, err := sqlite.OpenExisting(t.Context(), sqlite.Config{Path: h.db})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if code, out := h.run(h.restoreArgs(from, "--yes")...); code != admin.ExitBusy {
		t.Errorf("restore beside an open database: %d %s", code, out)
	}
	h.ok(h.restoreArgs(from, "--check")...)
	h.opts.Now = func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) }
	h.backup()
}

// A crash after the marker must stop every use of the database until --resume.
func TestInterruptedRestoreNeedsResume(t *testing.T) {
	h := newBackupHost(t)
	from := h.backup()
	data, err := os.ReadFile(h.db)
	if err != nil {
		t.Fatal(err)
	}
	h.write(backup.CandidatePath(h.db), string(data))
	h.write(backup.MarkerPath(h.db), "20261203T120000Z")

	if code, out := h.run("admin", "network", "list", "--db", h.db); code != admin.ExitConflict {
		t.Errorf("list: %d %s", code, out)
	}
	if code, out := h.run(h.restoreArgs(from, "--yes")...); code != admin.ExitConflict || !strings.Contains(out, "--resume") {
		t.Errorf("second restore: %d %s", code, out)
	}
	h.ok("admin", "restore", "--db", h.db, "--resume")
	h.noPlaintextLeft()
	h.ok("admin", "network", "list", "--db", h.db)
}

func TestBackupRemovesLeftoversAndOldFiles(t *testing.T) {
	h := newBackupHost(t)
	h.write(h.db+".backup", "left by a killed run")
	for day := 1; day <= 3; day++ {
		h.opts.Now = func() time.Time { return time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC) }
		h.ok("admin", "backup", "--db", h.db, "--backup-dir", h.dir, "--recipients-file", h.recipients, "--keep", "2")
	}
	h.noPlaintextLeft()
	entries, err := fs.Glob(os.DirFS(h.dir), "*")
	if err != nil || strings.Join(entries, " ") != "zedhub-20261202T000000Z.db.age zedhub-20261203T000000Z.db.age" {
		t.Errorf("%v %v", entries, err)
	}
	if code, _ := h.run("admin", "backup", "--db", h.db, "--backup-dir", h.dir, "--recipients-file", h.recipients); code != admin.ExitConflict {
		t.Errorf("a second backup in the same second: %d", code)
	}
}
