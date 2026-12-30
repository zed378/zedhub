//go:build windows

package winfile

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func openTest(t *testing.T) (*Trust, *Dir, string) {
	t.Helper()
	path := UseForTest(t)
	tr, err := current()
	if err != nil {
		t.Fatal(err)
	}
	d, err := tr.OpenDir(path, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return tr, d, path
}

func icacls(t *testing.T, args ...string) {
	t.Helper()
	// #nosec G204 -- fixed tool and test paths.
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v: %s", err, out)
	}
}

func TestFiles(t *testing.T) {
	_, d, path := openTest(t)
	if _, err := d.Read("a.key", 100); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if err := d.Write(".t-", "a.key", []byte("one"), false); err != nil {
		t.Fatal(err)
	}
	if err := d.Write(".t-", "a.key", []byte("two"), false); !errors.Is(err, ErrStorage) {
		t.Fatalf("overwrote a file: %v", err)
	}
	if got, err := d.Read("a.key", 100); err != nil || !bytes.Equal(got, []byte("one")) {
		t.Fatalf("read %q, %v", got, err)
	}
	if err := d.Write(".t-", "a.key", []byte("three"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("a.key", 4); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("limit ignored: %v", err)
	}
	if err := d.Rename("a.key", "b.key"); err != nil {
		t.Fatal(err)
	}
	if err := d.Write(".t-", "a.key", []byte("x"), false); err != nil {
		t.Fatal(err)
	}
	if err := d.Rename("a.key", "b.key"); !errors.Is(err, ErrStorage) {
		t.Fatalf("renamed over a file: %v", err)
	}
	if err := errors.Join(d.Remove("a.key"), d.Remove("a.key")); err != nil {
		t.Fatal(err)
	}
	names, err := d.Names(10)
	if err != nil || len(names) != 1 || names[0] != "b.key" {
		t.Fatalf("names %v, %v", names, err)
	}
	for _, name := range []string{"", ".", "..", `..\x`, "a/b", "b.key:stream", "C:"} {
		if _, err := d.Read(name, 100); !errors.Is(err, ErrUnsafe) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if err := os.Rename(path, path+"2"); err == nil {
		t.Fatal("the open folder was renamed")
	}
	if err := os.Rename(filepath.Dir(path), filepath.Dir(path)+"2"); err == nil {
		t.Fatal("the folder above was renamed")
	}
}

func TestAB20_AccessLists(t *testing.T) {
	const users = "*S-1-5-32-545"
	for name, change := range map[string]func(t *testing.T, dir, file string){
		"file for users":     func(t *testing.T, _, file string) { icacls(t, file, "/grant", users+":(R)") },
		"file for everybody": func(t *testing.T, _, file string) { icacls(t, file, "/grant", "*S-1-1-0:(RA)") },
		"second name": func(t *testing.T, dir, file string) {
			if err := os.Link(file, filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
		},
		"folder instead": func(t *testing.T, _, file string) {
			if err := errors.Join(os.Remove(file), os.Mkdir(file, 0o700)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, d, path := openTest(t)
			if err := d.Write(".t-", "a.key", []byte("one"), false); err != nil {
				t.Fatal(err)
			}
			change(t, path, filepath.Join(path, "a.key"))
			if data, err := d.Read("a.key", 100); err == nil {
				t.Fatalf("read %q", data)
			}
			for what, err := range map[string]error{"verify": d.Verify("a.key"), "remove": d.Remove("a.key"), "rename": d.Rename("a.key", "c")} {
				if err == nil {
					t.Errorf("%s accepted", what)
				}
			}
		})
	}
	for name, args := range map[string][]string{
		"folder for users":    {"/grant", users + ":(RX)"},
		"inherited later":     {"/grant", users + ":(OI)(IO)(R)"},
		"inheritance enabled": {"/inheritance:e"},
	} {
		t.Run(name, func(t *testing.T) {
			tr, d, path := openTest(t)
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			icacls(t, append([]string{path}, args...)...)
			if _, err := tr.OpenDir(path, true); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	t.Run("parent can be emptied by users", func(t *testing.T) {
		tr, d, path := openTest(t)
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		icacls(t, filepath.Dir(path), "/grant", users+":(DC)")
		if _, err := tr.OpenDir(path, true); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("accepted: %v", err)
		}
	})
	t.Run("foreign owner", func(t *testing.T) {
		_, d, path := openTest(t)
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		if windows.GetCurrentProcessToken().IsElevated() {
			t.Skip("the test user is an administrator")
		}
		system, err := System()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := system.OpenDir(path, true); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("a folder of a normal user was accepted: %v", err)
		}
	})
}

func TestPaths(t *testing.T) {
	tr, _, path := openTest(t)
	for _, p := range []string{"", "agent", `C:`, `C:\`, `C:agent`, `\\server\share\agent`, `\\?\C:\x`, path + `\..\agent`, path + `\`, path + ":x"} {
		if d, err := tr.OpenDir(p, false); !errors.Is(err, ErrUnsafe) {
			t.Errorf("path %q accepted: %v %v", p, d, err)
		}
	}
	if _, err := tr.OpenDir(filepath.Join(path, "missing"), false); err == nil {
		t.Error("missing folder accepted")
	}
	target := filepath.Join(filepath.Dir(path), "junction")
	// #nosec G204 -- a junction needs no rights, unlike a symbolic link.
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", target, path).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if _, err := tr.OpenDir(target, true); !errors.Is(err, ErrUnsafe) {
		t.Errorf("junction accepted: %v", err)
	}
	if _, err := tr.OpenDir(filepath.Join(target, "below"), true); !errors.Is(err, ErrUnsafe) {
		t.Errorf("folder behind a junction accepted: %v", err)
	}
}

func TestLock(t *testing.T) {
	_, d, _ := openTest(t)
	first, err := d.Lock("agent.lock", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Lock("agent.lock", false); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	if err := errors.Join(first.Close(), first.Close()); err != nil {
		t.Fatal(err)
	}
	second, err := d.Lock("agent.lock", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReadOutsideTheFolder(t *testing.T) {
	tr, d, path := openTest(t)
	if err := d.Write(".t-", "ca.pem", []byte("bundle"), false); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, "ca.pem")
	if got, err := tr.ReadPrivate(file, 100); err != nil || string(got) != "bundle" {
		t.Fatalf("read %q, %v", got, err)
	}
	icacls(t, file, "/grant", "*S-1-5-32-545:(R)")
	if _, err := tr.ReadPrivate(file, 100); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("private file for users: %v", err)
	}
	if got, err := tr.ReadShared(file, 100); err != nil || string(got) != "bundle" {
		t.Fatalf("shared file: %q, %v", got, err)
	}
	icacls(t, file, "/grant", "*S-1-5-32-545:(W)")
	if _, err := tr.ReadShared(file, 100); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("file that users may change: %v", err)
	}
}

func TestAB20_CheckProgram(t *testing.T) {
	const users = "*S-1-5-32-545"
	for name, tc := range map[string]struct {
		change func(t *testing.T, dir, file string)
		ok     bool
	}{
		"private":          {func(*testing.T, string, string) {}, true},
		"readable by all":  {func(t *testing.T, dir, file string) { icacls(t, dir, "/grant", users+":(OI)(CI)(RX)") }, true},
		"file for writing": {func(t *testing.T, _, file string) { icacls(t, file, "/grant", users+":(W)") }, false},
		"new files beside": {func(t *testing.T, dir, _ string) { icacls(t, dir, "/grant", users+":(WD)") }, false},
		"new files above":  {func(t *testing.T, dir, _ string) { icacls(t, filepath.Dir(dir), "/grant", users+":(WD)") }, true},
		"parent replaced":  {func(t *testing.T, dir, _ string) { icacls(t, filepath.Dir(dir), "/grant", users+":(DC)") }, false},
		"second name": {func(t *testing.T, dir, file string) {
			if err := os.Link(file, filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
		}, false},
		"missing": {func(t *testing.T, _, file string) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			tr, d, path := openTest(t)
			if err := errors.Join(d.Write(".t-", "zedhubd.exe", []byte("program"), false), d.Close()); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(path, "zedhubd.exe")
			tc.change(t, path, file)
			if err := tr.CheckProgram(file); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrUnsafe) {
				t.Fatalf("check: %v", err)
			}
		})
	}
	tr, _, path := openTest(t)
	for _, p := range []string{"", "zedhubd.exe", path, `\\server\share\zedhubd.exe`} {
		if err := tr.CheckProgram(p); !errors.Is(err, ErrUnsafe) {
			t.Errorf("path %q: %v", p, err)
		}
	}
}
