package packages

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/release"
)

type role struct {
	name, service, state, description string
	binaries, arches                  []string
}

var roles = []role{
	{"zedhub", "zedhubd.service", "agent", "Zedhub node agent and local command", []string{"zedhub", "zedhubd"}, []string{"amd64", "arm64", "armv7"}},
	{"zedhub-controller", "zedhub-controller.service", "controller", "Zedhub self-hosted network controller", []string{"zedhub-controller"}, []string{"amd64", "arm64"}},
	{"zedhub-relay", "zedhub-relay.service", "relay", "Zedhub ciphertext relay and STUN server", []string{"zedhub-relay"}, []string{"amd64", "arm64"}},
}

func packageDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("ZEDHUB_PACKAGE_DIR")
	if dir == "" {
		t.Skip("set ZEDHUB_PACKAGE_DIR to the output of scripts/package.sh to inspect built deb, rpm and tar.gz files")
	}
	return dir
}

func readArchive(t *testing.T, name string) archive {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	b, err := bounded(f, maxArchive)
	if err != nil {
		t.Fatal(err)
	}
	var a archive
	switch {
	case strings.HasSuffix(name, ".deb"):
		a, err = readDeb(b)
	case strings.HasSuffix(name, ".rpm"):
		a, err = readRPM(b)
	default:
		a.files, err = tarGzip(b)
	}
	if err != nil {
		t.Fatalf("%s: %v", filepath.Base(name), err)
	}
	return a
}

func builtPackages(t *testing.T, dir string, check func(*testing.T, role, string, string, string, archive)) {
	t.Helper()
	var expected []string
	packageVersion := ""
	for _, r := range roles {
		for _, arch := range r.arches {
			for _, format := range []string{"deb", "rpm", "tar.gz"} {
				matches, err := filepath.Glob(filepath.Join(dir, r.name+"_*_linux_"+arch+"."+format))
				if err != nil || len(matches) != 1 {
					t.Fatalf("need exactly one %s %s %s package: %v %v", r.name, arch, format, matches, err)
				}
				file := matches[0]
				expected = append(expected, filepath.Base(file))
				version := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(file), r.name+"_"), "_linux_"+arch+"."+format)
				if version == "" || strings.ContainsAny(version, "/\\ \n\r") {
					t.Fatal("invalid artifact version")
				}
				if packageVersion != "" && version != packageVersion {
					t.Fatal("mixed package versions")
				}
				packageVersion = version
				if format == "deb" {
					expected = append(expected, r.name+"_"+version+"_linux_"+arch+".cdx.json")
				}
				t.Run(filepath.Base(file), func(t *testing.T) { check(t, r, arch, format, version, readArchive(t, file)) })
			}
			if r.name == "zedhub-controller" || r.name == "zedhub-relay" {
				expected = append(expected, r.name+"_"+packageVersion+"_linux_"+arch+".image.tar")
			}
		}
	}
	var actual []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	winZip := "zedhub_" + packageVersion + "_windows_amd64.zip"
	if _, err := os.Stat(filepath.Join(dir, winZip)); err == nil {
		expected = append(expected, winZip)
	}
	expected = append(expected, "SHA256SUMS")
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("unexpected package output directory %s", entry.Name())
		}
		actual = append(actual, entry.Name())
	}
	sort.Strings(expected)
	sort.Strings(actual)
	if !reflect.DeepEqual(actual, expected) {
		t.Errorf("artifact matrix = %v, want %v", actual, expected)
	}
}

func TestAB20_PackagePathsModesOwnersAndMetadata(t *testing.T) {
	checkContents(t, packageDir(t))
}

func checkContents(t *testing.T, dir string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stamp, err := exec.CommandContext(ctx, "git", "show", "-s", "--format=%ct", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(string(stamp)), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	builtPackages(t, dir, func(t *testing.T, r role, arch, format, version string, a archive) {
		for _, stamp := range a.stamps {
			if stamp != epoch {
				t.Errorf("archive timestamp = %d, want commit timestamp %d", stamp, epoch)
			}
		}
		for name, m := range a.control {
			if m.mtime != epoch {
				t.Errorf("control %s timestamp = %d, want %d", name, m.mtime, epoch)
			}
		}
		expected := map[string]member{}
		add := func(name string, mode uint32, config bool, data []byte) {
			expected[name] = member{name: name, mode: mode, user: "root", group: "root", config: config, data: data}
		}
		unit := source(t, "deploy/systemd/"+r.service)
		if r.name == "zedhub" {
			unit = bytes.ReplaceAll(unit, []byte("/usr/local/bin/zedhubd"), []byte("/usr/bin/zedhubd"))
		}
		add("usr/lib/systemd/system/"+r.service, 0o644, false, unit)
		if r.name == "zedhub-controller" {
			for _, extra := range []string{"zedhub-controller-backup.service", "zedhub-controller-backup.timer"} {
				add("usr/lib/systemd/system/"+extra, 0o644, false, source(t, "deploy/systemd/"+extra))
			}
			add("etc/zedhub/controller.env", 0o600, format != "tar.gz", source(t, "deploy/package/controller.env"))
		}
		for _, binary := range r.binaries {
			m, ok := a.files["usr/bin/"+binary]
			if !ok {
				t.Fatalf("missing binary %s", binary)
			}
			add("usr/bin/"+binary, 0o755, false, nil)
			for name, data := range expectedLicenses(t, m.data, arch) {
				add("usr/share/doc/"+r.name+"/licenses/"+name, 0o644, false, data)
			}
		}
		add("usr/share/doc/"+r.name+"/LICENSE", 0o644, false, source(t, "LICENSE"))
		readme := a.files["usr/share/doc/"+r.name+"/README"].data
		for _, want := range []string{"No signed release exists yet.", "/usr/", "/etc/", "/var/lib/zedhub/" + r.state, r.service, version} {
			if !bytes.Contains(readme, []byte(want)) {
				t.Errorf("README missing %q", want)
			}
		}
		add("usr/share/doc/"+r.name+"/README", 0o644, false, nil)
		dirs := map[string]bool{"etc": true, "etc/zedhub": true}
		for name := range expected {
			for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
				dirs[dir] = true
			}
		}
		for dir := range dirs {
			// Fedora refuses an rpm that owns the folders of the system.
			if format == "rpm" && dir != "etc/zedhub" && !strings.HasPrefix(dir, "usr/share/doc/") {
				continue
			}
			expected[dir] = member{name: dir, mode: 0o755, user: "root", group: "root", dir: true}
		}
		if len(a.files) != len(expected) {
			t.Errorf("file count = %d, want %d", len(a.files), len(expected))
		}
		for name, got := range a.files {
			if got.mtime != epoch {
				t.Errorf("%s timestamp = %d, want %d", name, got.mtime, epoch)
			}
			want, ok := expected[name]
			if !ok {
				t.Errorf("unexpected path %s", name)
				continue
			}
			if got.mode != want.mode || got.uid != 0 || got.gid != 0 || got.user != "root" || got.group != "root" || got.dir != want.dir || got.config != want.config || got.mode&0o7022 != 0 {
				t.Errorf("unsafe metadata %s: mode=%#o owner=%d:%d (%s:%s) dir=%t config=%t", name, got.mode, got.uid, got.gid, got.user, got.group, got.dir, got.config)
			}
			if want.data != nil && !bytes.Equal(got.data, want.data) {
				t.Errorf("content differs for %s", name)
			}
		}
		for name := range expected {
			if _, ok := a.files[name]; !ok {
				t.Errorf("missing path %s", name)
			}
		}
		if format != "tar.gz" {
			checkMetadata(t, r, arch, format, version, a)
		}
		checkSBOM(t, dir, r, arch, version, a)
	})
	artifacts, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	var checksummed []string
	for _, file := range artifacts {
		if filepath.Base(file) != "SHA256SUMS" {
			checksummed = append(checksummed, file)
		}
	}
	if err := release.VerifyChecksumsFile(filepath.Join(dir, "SHA256SUMS"), checksummed); err != nil {
		t.Fatal(err)
	}
}

func offlineGo(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off", "GOTELEMETRY=off", "GOFLAGS=-mod=readonly")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("offline Go %v: %v", args, err)
	}
	return out
}

func checkSBOM(t *testing.T, dir string, r role, arch, version string, a archive) {
	t.Helper()
	extracted := t.TempDir()
	var files []string
	for _, binary := range r.binaries {
		file := filepath.Join(extracted, binary)
		if err := os.WriteFile(file, a.files["usr/bin/"+binary].data, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	sbom, err := os.ReadFile(filepath.Join(dir, r.name+"_"+version+"_linux_"+arch+".cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	cache := strings.TrimSpace(string(offlineGo(t, "env", "GOMODCACHE")))
	if err := release.VerifyArtifactSBOMWithConsole(sbom, version, files, cache, consoleLock, true); err != nil {
		t.Fatal(err)
	}
}

func expectedLicenses(t *testing.T, data []byte, arch string) map[string][]byte {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "binary")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := buildinfo.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	wantArch := arch
	if arch == "armv7" {
		wantArch = "arm"
	}
	if info.GoVersion != "go1.27.5" || settings["GOOS"] != "linux" || settings["GOARCH"] != wantArch || settings["CGO_ENABLED"] != "0" || (arch == "armv7" && !strings.HasPrefix(settings["GOARM"], "7")) {
		t.Fatal("wrong binary target")
	}
	result := map[string][]byte{}
	goLicense, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(offlineGo(t, "env", "GOROOT"))), "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	result["go/LICENSE"] = goLicense
	for _, dep := range info.Deps {
		if dep.Replace != nil {
			dep = dep.Replace
		}
		id := dep.Path + "@" + dep.Version
		for name, text := range moduleLicenses(t, id) {
			result[id+"/"+name] = text
		}
	}
	embedded, err := release.EmbedsConsole(file)
	if err != nil {
		t.Fatal(err)
	}
	if !embedded {
		return result
	}
	// ADR-238: the browser bundle holds code of these npm packages.
	packages, err := release.ReadConsoleRuntimePackages(consoleLock)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packages {
		for name, text := range licenseTexts(t, filepath.Join("../../console/node_modules", filepath.FromSlash(p.Name))) {
			result["npm/"+p.Name+"@"+p.Version+"/"+name] = text
		}
	}
	return result
}

const consoleLock = "../../console/package-lock.json"

// readModules keeps the texts, because every package repeats the same modules
// and each question to the go command takes a moment.
var readModules = map[string]map[string][]byte{}

func moduleLicenses(t *testing.T, id string) map[string][]byte {
	t.Helper()
	if texts, ok := readModules[id]; ok {
		return texts
	}
	var mod struct{ Dir string }
	if err := json.Unmarshal(offlineGo(t, "list", "-m", "-json", id), &mod); err != nil || mod.Dir == "" {
		t.Fatalf("no cached module for %s", id)
	}
	texts := licenseTexts(t, mod.Dir)
	readModules[id] = texts
	return texts
}

func licenseTexts(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string][]byte{}
	found := false
	for _, entry := range entries {
		u := strings.ToUpper(entry.Name())
		isLicense := strings.HasPrefix(u, "LICENSE") || strings.HasPrefix(u, "LICENCE") || strings.HasPrefix(u, "COPYING") || u == "UNLICENSE"
		if !isLicense && !strings.HasPrefix(u, "NOTICE") && !strings.HasPrefix(u, "COPYRIGHT") {
			continue
		}
		if !entry.Type().IsRegular() {
			t.Fatal("non-regular license")
		}
		b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil || len(bytes.TrimSpace(b)) == 0 {
			t.Fatalf("empty or unreadable license in %s", dir)
		}
		result[entry.Name()] = b
		found = found || isLicense
	}
	if !found {
		t.Fatalf("no license text in %s", dir)
	}
	return result
}

func checkMetadata(t *testing.T, r role, arch, format, version string, a archive) {
	t.Helper()
	// Without nft the agent of an installed package cannot start.
	depends := map[string]string{"zedhub deb": "nftables (>= 1.1.3), netbase", "zedhub rpm": "nftables >= 1.1.3"}[r.name+" "+format]
	if format == "deb" {
		debArch := map[string]string{"amd64": "amd64", "arm64": "arm64", "armv7": "armhf"}[arch]
		for key, want := range map[string]string{"Package": r.name, "Version": version + "-1", "Architecture": debArch, "Section": "net", "Priority": "optional", "Maintainer": "Zedhub contributors", "Homepage": "https://github.com/zed378/zedhub", "Description": r.description, "Depends": depends} {
			if a.meta[key] != want {
				t.Errorf("deb %s = %q, want %q", key, a.meta[key], want)
			}
		}
		wantControl := []string{"control", "md5sums", "postinst", "postrm", "prerm"}
		if r.name == "zedhub-controller" {
			wantControl = append(wantControl, "conffiles")
		}
		sort.Strings(wantControl)
		var gotControl []string
		for name, m := range a.control {
			gotControl = append(gotControl, name)
			mode := uint32(0o644)
			if name == "postinst" || name == "prerm" || name == "postrm" {
				mode = 0o755
			}
			if m.mode != mode || m.uid != 0 || m.gid != 0 || m.mode&0o7022 != 0 || m.dir {
				t.Errorf("unsafe deb control entry %s", name)
			}
		}
		sort.Strings(gotControl)
		if !reflect.DeepEqual(gotControl, wantControl) {
			t.Errorf("deb control paths = %v, want %v", gotControl, wantControl)
		}
	} else {
		rpmArch := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "armv7": "armv7hl"}[arch]
		for key, want := range map[string]string{"name": r.name, "version": version, "release": "1", "arch": rpmArch, "os": "linux", "license": "Apache-2.0", "summary": r.description, "description": r.description, "depends": depends} {
			if a.meta[key] != want {
				t.Errorf("rpm %s = %q, want %q", key, a.meta[key], want)
			}
		}
	}
	for _, hook := range []string{"postinstall", "preremove", "postremove"} {
		units := r.service
		if r.name == "zedhub-controller" {
			units += " zedhub-controller-backup.timer"
		}
		want := strings.NewReplacer("@SERVICE@", r.service, "@UNITS@", units, "@STATE@", r.state, "@PACKAGE@", r.name).Replace(string(source(t, "deploy/package/"+hook+".sh")))
		if a.scripts[hook] != want {
			t.Errorf("%s script differs from reviewed source", hook)
		}
	}
}

func hasPrivateKeyPEM(data []byte) bool {
	rest := data
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			return true
		}
		rest = next
	}
	return false
}

func checkNoSecrets(t *testing.T, files map[string]member) {
	t.Helper()
	for name, m := range files {
		if strings.HasPrefix(name, "var/") || strings.HasSuffix(name, ".key") || strings.HasSuffix(name, ".db") || strings.HasSuffix(name, ".pepper") || strings.HasSuffix(name, ".json") {
			t.Errorf("unexpected state or credential file %s", name)
		}
		if hasPrivateKeyPEM(m.data) {
			t.Errorf("private key in %s", name)
		}
	}
}

func TestAB21_PackagesExcludePrivateKeyMaterial(t *testing.T) {
	builtPackages(t, packageDir(t), func(t *testing.T, _ role, _, _, _ string, a archive) {
		checkNoSecrets(t, a.files)
	})
}

func TestAB23_ChecksumRefusesChangedByte(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "synthetic.deb")
	data := []byte("synthetic package, not an installable archive")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sums := filepath.Join(dir, "SHA256SUMS")
	if err := release.WriteChecksumsText(sums, []string{file}); err != nil {
		t.Fatal(err)
	}
	if err := release.VerifyChecksumsFile(sums, []string{file}); err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 1
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := release.VerifyChecksumsFile(sums, []string{file}); err == nil {
		t.Fatal("checksum accepted a changed package byte")
	}
}

func TestNFPMBuildsReproduciblePackages(t *testing.T) {
	buildDir := os.Getenv("ZEDHUB_BUILD_DIR")
	if buildDir == "" {
		t.Skip("set ZEDHUB_BUILD_DIR to the output of scripts/build-all.sh; make packages does it")
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is required to locate the main checkout's pinned nfpm")
	}
	cmd := exec.Command(git, "rev-parse", "--path-format=absolute", "--git-common-dir")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	nfpm := filepath.Join(filepath.Dir(strings.TrimSpace(string(out))), ".tools", "bin", "nfpm"+suffix)
	if _, err := os.Stat(nfpm); errors.Is(err, os.ErrNotExist) {
		t.Skip("missing pinned nfpm v2.49.2 in main checkout: " + nfpm)
	} else if err != nil {
		t.Fatal(err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Git Bash or Bash is required for package build tests")
	}
	dir := t.TempDir()
	if buildDir, err = filepath.Abs(buildDir); err != nil {
		t.Fatal(err)
	}
	run := func(script string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bash, append([]string{script}, args...)...)
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off", "GOTELEMETRY=off", "NFPM_BIN="+nfpm)
		cmd.WaitDelay = 5 * time.Second
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
	}
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	run("scripts/package.sh", buildDir, a)
	run("scripts/package.sh", buildDir, b)
	entries, err := os.ReadDir(a)
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.ReadDir(b)
	if err != nil || len(entries) != len(other) {
		t.Fatal("different output lists")
	}
	for _, entry := range entries {
		x, err := os.ReadFile(filepath.Join(a, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		y, err := os.ReadFile(filepath.Join(b, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(x, y) {
			t.Errorf("non-reproducible %s", entry.Name())
		}
	}
	checkContents(t, a)
}

func TestArchiveReadersRejectTruncationAndOversize(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("!<arch>\n"), []byte("!<arch>\nshort")} {
		if _, err := readDeb(data); err == nil {
			t.Errorf("accepted invalid deb %q", data)
		}
		if _, err := readRPM(data); err == nil {
			t.Errorf("accepted invalid rpm %q", data)
		}
		if _, err := readCPIO(data); err == nil {
			t.Errorf("accepted invalid cpio %q", data)
		}
	}
	if _, _, err := rpmHeader(make([]byte, 16), 0); err == nil {
		t.Fatal("accepted invalid header")
	}
	if _, err := bounded(strings.NewReader("12345"), 4); err == nil {
		t.Fatal("reader limit not enforced")
	}
	for _, name := range []string{"../key", "/etc/key", "usr/../key", "usr\\key"} {
		if _, err := cleanName(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
}

func Example_packageVerification() {
	fmt.Println("Set ZEDHUB_PACKAGE_DIR, then run go test ./test/packages offline.")
	// Output: Set ZEDHUB_PACKAGE_DIR, then run go test ./test/packages offline.
}
