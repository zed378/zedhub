//go:build linux

package abuse

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/diag"
)

func TestAB21_KeyDiagnostics_SuccessAndRestartNoSecretLeak(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent-state")
	first, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal("create synthetic identity")
	}
	second, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal("reload synthetic identity")
	}
	firstPublic, secondPublic := first.PublicKeys(), second.PublicKeys()
	private := readSyntheticPrivateMaterial(t, dir)
	if firstPublic != secondPublic {
		t.Fatal("restart did not preserve public identity")
	}
	challenge := []byte("synthetic challenge")
	if !bytes.Equal(first.SignChallenge(challenge), second.SignChallenge(challenge)) {
		t.Fatal("machine key changed across restart")
	}
	output := fmt.Sprint(first) + fmt.Sprintf("%+v %#v %x %s %q", first, first, first, first, first)
	for _, value := range []any{first, *first, second, struct{ Identity keys.Identity }{*second}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
			output += fmt.Sprintf(format, value)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal("serialize safe diagnostic structure")
		}
		output += string(encoded)
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("synthetic identity", "identity", value)
		output += log.String()
	}
	assertSafeKeyDiagnostics(t, output, private)
	// AB-21: reflection does not invoke redaction methods on unexported fields.
	container := struct{ identity keys.Identity }{*first}
	for _, format := range []string{"%v", "%+v", "%#v", "%x", "%s", "%q"} {
		assertSafeKeyDiagnostics(t, fmt.Sprintf(format, container), private)
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(output)); err != nil {
		t.Fatalf("formatted identity failed diagnostic scan: %v", err)
	}
	for _, public := range [][]byte{firstPublic.Machine[:], firstPublic.Node[:], firstPublic.Disco[:]} {
		if bytes.Contains([]byte(output), public) {
			t.Fatal("identity formatting included key bytes")
		}
	}
}

func readSyntheticPrivateMaterial(t *testing.T, dir string) [][]byte {
	t.Helper()
	var result [][]byte
	for _, name := range []string{"machine.key", "node.key", "disco.key"} {
		record, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(record) < 40 {
			t.Fatal("read generated synthetic record")
		}
		result = append(result, bytes.Clone(record[8:40]))
		if name == "machine.key" {
			result = append(result, bytes.Clone(record[8:]))
		}
	}
	return result
}

func assertSafeKeyDiagnostics(t *testing.T, output string, private [][]byte) {
	t.Helper()
	if strings.Contains(output, "SYNTHETIC_SECRET_") {
		t.Fatal("diagnostic leaked a synthetic sentinel")
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(output)); err != nil {
		t.Fatal("diagnostic failed secret scanner")
	}
	for _, secret := range private {
		for _, encoded := range []string{string(secret), hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawStdEncoding.EncodeToString(secret), base64.URLEncoding.EncodeToString(secret), fmt.Sprintf("%d", secret)} {
			if strings.Contains(output, encoded) {
				t.Fatal("diagnostic leaked generated private bytes")
			}
		}
	}
}

func TestAB21_KeyDiagnostics_StartupAndPermissionFailureNoSecretLeak(t *testing.T) {
	for _, kind := range []string{"directory mode", "unwritable directory", "file mode", "symlink", "missing record", "foreign owner"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "foreign owner" && os.Geteuid() != 0 {
				t.Skip("requires root to change ownership; coordinator root gate must cover this case")
			}
			dir := filepath.Join(t.TempDir(), "SYNTHETIC_SECRET_ab21path")
			if _, err := keys.LoadOrCreate(dir); err != nil {
				t.Fatal("create synthetic identity")
			}
			private := readSyntheticPrivateMaterial(t, dir)
			path := filepath.Join(dir, "machine.key")
			switch kind {
			case "directory mode":
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal("set directory mode")
				}
			case "unwritable directory":
				if err := os.Chmod(dir, 0o500); err != nil {
					t.Fatal("set unwritable directory mode")
				}
				t.Cleanup(func() {
					if err := os.Chmod(dir, 0o700); err != nil {
						t.Error("restore directory mode")
					}
				})
			case "file mode":
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal("set file mode")
				}
			case "symlink":
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal("move synthetic record")
				}
				if err := os.Symlink(path+".original", path); err != nil {
					t.Fatal("create symlink")
				}
			case "missing record":
				if err := os.Remove(path); err != nil {
					t.Fatal("remove synthetic record")
				}
			case "foreign owner":
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Fatal("set foreign owner")
				}
			}
			_, err := keys.LoadOrCreate(dir)
			if err == nil {
				t.Fatal("untrusted storage accepted")
			}
			assertSafeKeyDiagnostics(t, fmt.Sprintf("%v %+v %#v", err, err, err), private)
		})
	}
	dir := filepath.Join(t.TempDir(), "agent-state")
	if _, err := keys.LoadOrCreate(dir); err != nil {
		t.Fatal("create synthetic identity")
	}
	if err := os.Chmod(filepath.Join(dir, "machine.key"), 0o644); err != nil {
		t.Fatal("make test file permissive")
	}
	_, err := keys.LoadOrCreate(dir)
	if err == nil {
		t.Fatal("permissive key file was accepted")
	}
	if scanErr := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(err.Error())); scanErr != nil {
		t.Fatalf("permission error failed diagnostic scan: %v", scanErr)
	}
}

func TestAB21_KeyDiagnostics_MalformedInputAndReconnectNoSecretLeak(t *testing.T) {
	for _, name := range []string{"machine.key", "node.key", "disco.key"} {
		for _, size := range []int{0, 2, 64<<10 + 1} {
			t.Run(fmt.Sprintf("%s/%d", name, size), func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "state")
				if _, err := keys.LoadOrCreate(dir); err != nil {
					t.Fatal("create synthetic identity")
				}
				private := readSyntheticPrivateMaterial(t, dir)
				if err := os.WriteFile(filepath.Join(dir, name), bytes.Repeat([]byte{'x'}, size), 0o600); err != nil {
					t.Fatal("write malformed synthetic record")
				}
				_, err := keys.LoadOrCreate(dir)
				if err == nil {
					t.Fatal("malformed record accepted")
				}
				assertSafeKeyDiagnostics(t, err.Error(), private)
			})
		}
	}
	dir := filepath.Join(t.TempDir(), "agent-state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal("create owner-only test directory")
	}
	const canary = "SYNTHETIC_SECRET_ab21malformed"
	if err := os.WriteFile(filepath.Join(dir, "machine.key"), []byte(canary), 0o600); err != nil {
		t.Fatal("write malformed synthetic record")
	}
	_, err := keys.LoadOrCreate(dir)
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Fatal("malformed-input error was missing or disclosed the synthetic canary")
	}
	if scanErr := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(err.Error())); scanErr != nil {
		t.Fatalf("malformed-input error failed diagnostic scan: %v", scanErr)
	}
	// The transport is implemented by P1-06/P1-07; exercise the diagnostic
	// sanitizer here without claiming a live reconnect path exists yet.
	reconnect := diag.Redact("reconnect failed token=" + canary)
	if scanErr := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(reconnect)); scanErr != nil {
		t.Fatalf("redacted reconnect diagnostic failed scan: %v", scanErr)
	}
	// AB-21: simulate a recovery boundary; transport recovery wiring belongs to P1-06.
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				assertSafeKeyDiagnostics(t, diag.Redact(fmt.Sprint(recovered)), nil)
			}
		}()
		panic("reconnect failed token=" + canary)
	}()
}
