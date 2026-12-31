// Command package-tools stages Linux packages without inheriting host metadata (ADR-222).
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/controller/console"
	"github.com/zed378/zedhub/internal/release"
	"go.yaml.in/yaml/v3"
)

const maxFile = 128 << 20

const pinnedGo = "go1.27.5"

type fileInfo struct {
	Mode  uint32 `yaml:"mode"`
	Owner string `yaml:"owner"`
	Group string `yaml:"group"`
	MTime string `yaml:"mtime,omitempty"`
}

type content struct {
	Src  string   `yaml:"src,omitempty"`
	Dst  string   `yaml:"dst"`
	Type string   `yaml:"type,omitempty"`
	Info fileInfo `yaml:"file_info"`
}

type packageConfig struct {
	Name            string            `yaml:"name"`
	Arch            string            `yaml:"arch"`
	Platform        string            `yaml:"platform"`
	Version         string            `yaml:"version"`
	VersionSchema   string            `yaml:"version_schema"`
	Release         string            `yaml:"release"`
	Section         string            `yaml:"section"`
	Priority        string            `yaml:"priority"`
	Maintainer      string            `yaml:"maintainer"`
	Vendor          string            `yaml:"vendor"`
	Homepage        string            `yaml:"homepage"`
	Description     string            `yaml:"description"`
	License         string            `yaml:"license"`
	DisableGlobbing bool              `yaml:"disable_globbing"`
	Contents        []content         `yaml:"contents"`
	Scripts         map[string]string `yaml:"scripts"`
	Deb             map[string]string `yaml:"deb"`
	Overrides       map[string]struct {
		Depends []string `yaml:"depends"`
	} `yaml:"overrides,omitempty"`
	RPM map[string]string `yaml:"rpm"`
}

type layout struct {
	DirectoryMode uint32 `yaml:"directory_mode"`
	DocumentMode  uint32 `yaml:"document_mode"`
	Owner         string `yaml:"owner"`
	Group         string `yaml:"group"`
}

func main() {
	input := flag.String("input", "", "build-all output folder")
	output := flag.String("output", "", "new or empty package folder")
	nfpm := flag.String("nfpm", "", "pinned nfpm binary")
	flag.Parse()
	if *input == "" || *output == "" || *nfpm == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: package-tools -input BUILD_OUTPUT -output PACKAGE_OUTPUT -nfpm NFPM")
		os.Exit(2)
	}
	if err := build(*input, *output, *nfpm); err != nil {
		fmt.Fprintln(os.Stderr, "package:", err)
		os.Exit(1)
	}
}

func readFile(name string) ([]byte, error) {
	f, err := os.Open(name) // #nosec G304 -- build tool: the caller names the build output and repository files.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxFile {
		return nil, errors.New("input is not a bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = errors.New("input size limit")
	}
	return b, err
}

func textFile(name string) ([]byte, error) {
	b, err := readFile(name)
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), err
}

func loadYAML(name string, v any) error {
	b, err := textFile(name)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	return d.Decode(v)
}

type commandOutput struct{ bytes.Buffer }

func (w *commandOutput) Write(p []byte) (int, error) {
	if w.Len()+len(p) > 8<<20 {
		return 0, errors.New("command output limit")
	}
	return w.Buffer.Write(p)
}

func command(dir, executable string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...) // #nosec G204 -- build tool: runs git, go and the pinned nfpm without a shell.
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off", "GOTELEMETRY=off", "GOFLAGS=-mod=readonly", "TZ=UTC", "LC_ALL=C")
	var out, stderr commandOutput
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", filepath.Base(executable), strings.Join(args, " "), err, &stderr)
	}
	return out.Bytes(), nil
}

func verifyManifest(input, version string) (map[string]string, error) {
	b, err := readFile(filepath.Join(input, "build-manifest.txt"))
	if err != nil {
		return nil, err
	}
	files := make(map[string]string)
	s := bufio.NewScanner(bytes.NewReader(b))
	s.Buffer(make([]byte, 4096), 1<<20)
	status := ""
	for s.Scan() {
		line := strings.TrimSuffix(s.Text(), "\r")
		if strings.HasPrefix(line, "status=") {
			status = strings.TrimPrefix(line, "status=")
			continue
		}
		if !strings.HasPrefix(line, "artifact=") {
			if strings.HasPrefix(line, "failed_artifact=") {
				return nil, errors.New("build manifest contains a failed artifact")
			}
			continue
		}
		if status == "complete" {
			return nil, errors.New("artifact after completed manifest")
		}
		name, rest, ok := strings.Cut(strings.TrimPrefix(line, "artifact="), " GOOS=")
		if !ok {
			return nil, errors.New("malformed build manifest artifact")
		}
		name = strings.ReplaceAll(name, "\\", "/")
		for _, part := range strings.Split(name, "/") {
			if part == ".." || part == "." {
				return nil, errors.New("unsafe build manifest path")
			}
		}
		values := strings.Fields("GOOS=" + rest)
		fields := make(map[string]string)
		for _, value := range values {
			k, v, ok := strings.Cut(value, "=")
			if !ok || fields[k] != "" {
				return nil, errors.New("malformed build manifest fields")
			}
			fields[k] = v
		}
		platform := fields["GOOS"] + "-" + fields["GOARCH"]
		if fields["GOARCH"] == "arm" {
			platform += "v" + fields["GOARM"]
		}
		if path.Base(path.Dir(name)) != platform || fields["CGO_ENABLED"] != "0" || fields["flags"] != "-trimpath,-buildvcs=false,-ldflags=-X=main.version="+version {
			return nil, errors.New("build manifest target, flags or version mismatch; rebuild the binaries")
		}
		key := platform + "/" + path.Base(name)
		if _, exists := files[key]; exists {
			return nil, errors.New("duplicate build manifest artifact")
		}
		full := filepath.Join(input, filepath.FromSlash(key))
		st, err := os.Lstat(full)
		if err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("missing or unsafe artifact %s", key)
		}
		data, err := readFile(full)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		expected, err := hex.DecodeString(fields["sha256"])
		if err != nil || !bytes.Equal(expected, sum[:]) {
			return nil, fmt.Errorf("SHA-256 mismatch for %s", key)
		}
		files[key] = full
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if status != "complete" || len(files) == 0 {
		return nil, errors.New("build manifest is not complete")
	}
	return files, nil
}

func packageVersion(tag, revision string) string {
	if regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`).MatchString(tag) {
		return tag[1:]
	}
	return "0.0.0~dev." + revision
}

func cleanBuildSource(input, revision string) (bool, error) {
	b, err := readFile(filepath.Join(input, "build-manifest.txt"))
	if err != nil {
		return false, err
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(b), "\n") {
		key, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if !ok || (key != "source_commit" && key != "source_dirty") {
			continue
		}
		if _, exists := values[key]; exists {
			return false, errors.New("duplicate build source metadata")
		}
		values[key] = value
	}
	commit := values["source_commit"]
	if commit != "" && commit != "unknown" && commit != revision {
		return false, errors.New("build source commit differs from packaging HEAD; rebuild the binaries")
	}
	return commit == revision && values["source_dirty"] == "no", nil
}

func sourceVersion(input string) (string, string, time.Time, error) {
	rev, err := command("", "git", "rev-parse", "--verify", "HEAD")
	if err != nil {
		return "", "", time.Time{}, err
	}
	stamp, err := command("", "git", "show", "-s", "--format=%ct", "HEAD")
	if err != nil {
		return "", "", time.Time{}, err
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(string(stamp)), 10, 64)
	if err != nil || epoch < 0 || epoch > 1<<32-1 {
		return "", "", time.Time{}, errors.New("invalid commit timestamp")
	}
	tags, err := command("", "git", "tag", "--points-at", "HEAD")
	if err != nil {
		return "", "", time.Time{}, err
	}
	var exact []string
	for _, tag := range strings.Fields(string(tags)) {
		if !strings.HasPrefix(packageVersion(tag, ""), "0.0.0~dev.") {
			exact = append(exact, tag)
		}
	}
	if len(exact) > 1 {
		return "", "", time.Time{}, errors.New("multiple exact release tags on HEAD")
	}
	tag := ""
	if len(exact) == 1 {
		tag = exact[0]
	}
	clean, err := cleanBuildSource(input, strings.TrimSpace(string(rev)))
	if err != nil {
		return "", "", time.Time{}, err
	}
	status, err := command("", "git", "status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		return "", "", time.Time{}, err
	}
	if !clean || len(bytes.TrimSpace(status)) != 0 {
		tag = ""
	}
	revision := strings.TrimSpace(string(rev))
	return packageVersion(tag, revision), revision, time.Unix(epoch, 0).UTC(), nil
}

func binaryInfo(file string) (*debug.BuildInfo, error) {
	out, err := command("", "go", "version", "-m", file)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return nil, errors.New("binary has no Go build information")
	}
	var info strings.Builder
	for _, line := range lines[1:] {
		info.WriteString(strings.TrimPrefix(strings.TrimSuffix(line, "\r"), "\t"))
		info.WriteByte('\n')
	}
	buildInfo, err := debug.ParseBuildInfo(info.String())
	if err != nil {
		return nil, err
	}
	_, goVersion, ok := strings.Cut(strings.TrimSuffix(lines[0], "\r"), ": ")
	if !ok {
		return nil, errors.New("binary has no Go compiler version")
	}
	buildInfo.GoVersion = goVersion
	return buildInfo, nil
}

func licenseFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	hasLicense := false
	for _, entry := range entries {
		upper := strings.ToUpper(entry.Name())
		license := strings.HasPrefix(upper, "LICENSE") || strings.HasPrefix(upper, "LICENCE") || strings.HasPrefix(upper, "COPYING") || upper == "UNLICENSE"
		if license || strings.HasPrefix(upper, "NOTICE") || strings.HasPrefix(upper, "COPYRIGHT") {
			if !entry.Type().IsRegular() {
				return nil, errors.New("license is not a regular file")
			}
			b, err := readFile(filepath.Join(dir, entry.Name()))
			if err != nil || len(bytes.TrimSpace(b)) == 0 {
				return nil, errors.New("license is missing or empty")
			}
			files = append(files, entry.Name())
			hasLicense = hasLicense || license
		}
	}
	if !hasLicense {
		return nil, fmt.Errorf("no license file in module cache directory %s", dir)
	}
	sort.Strings(files)
	return files, nil
}

func licenses(binaries []string) (map[string][]byte, error) {
	result := make(map[string][]byte)
	root, err := command("", "go", "env", "GOROOT")
	if err != nil {
		return nil, err
	}
	goLicense, err := readFile(filepath.Join(strings.TrimSpace(string(root)), "LICENSE"))
	if err != nil {
		return nil, err
	}
	result["go/LICENSE"] = goLicense
	seen := make(map[string]bool)
	cache, err := command("", "go", "env", "GOMODCACHE")
	if err != nil {
		return nil, err
	}
	cacheDir := strings.TrimSpace(string(cache))
	for _, file := range binaries {
		info, err := binaryInfo(file)
		if err != nil {
			return nil, err
		}
		for _, dep := range info.Deps {
			if dep.Replace != nil {
				dep = dep.Replace
			}
			if dep.Version == "" || dep.Version == "(devel)" {
				return nil, errors.New("unversioned module replacement cannot be packaged")
			}
			id := dep.Path + "@" + dep.Version
			if seen[id] {
				continue
			}
			seen[id] = true
			out, err := command("", "go", "list", "-m", "-json", id)
			if err != nil {
				return nil, fmt.Errorf("offline license lookup for %s: %w", id, err)
			}
			var mod struct{ Path, Version, Dir string }
			if err := json.Unmarshal(out, &mod); err != nil {
				return nil, err
			}
			rel, err := filepath.Rel(cacheDir, mod.Dir)
			if err != nil || mod.Dir == "" || mod.Path != dep.Path || mod.Version != dep.Version || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
				return nil, fmt.Errorf("module %s is not in the offline module cache", id)
			}
			files, err := licenseFiles(mod.Dir)
			if err != nil {
				return nil, fmt.Errorf("module %s: %w", id, err)
			}
			for _, name := range files {
				b, err := readFile(filepath.Join(mod.Dir, name))
				if err != nil {
					return nil, err
				}
				result[id+"/"+name] = b
			}
		}
	}
	return result, nil
}

func stageFile(work, dst string, data []byte) (string, error) {
	if !strings.HasPrefix(dst, "/") || path.Clean(dst) != dst || strings.Contains(dst, "\\") {
		return "", errors.New("unsafe package destination")
	}
	src := filepath.Join(work, "stage", filepath.FromSlash(strings.TrimPrefix(dst, "/")))
	if err := os.MkdirAll(filepath.Dir(src), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(src, data, 0o600); err != nil {
		return "", err
	}
	return src, nil
}

func stage(work, name, arch, version string, epoch time.Time, files map[string]string) (packageConfig, error) {
	var cfg packageConfig
	var modes layout
	if err := loadYAML("deploy/package/"+name+".yaml", &cfg); err != nil {
		return cfg, err
	}
	if err := loadYAML("deploy/package/layout.yaml", &modes); err != nil {
		return cfg, err
	}
	if cfg.Name != name || modes.DirectoryMode != 0o755 || modes.DocumentMode != 0o644 || modes.Owner != "root" || modes.Group != "root" {
		return cfg, errors.New("unsafe package layout configuration")
	}
	cfg.Arch, cfg.Version = arch, version
	if arch == "armv7" {
		cfg.Arch = "arm7"
	}
	cfg.RPM["buildhost"] = "zedhub"
	service, state := name+".service", strings.TrimPrefix(name, "zedhub-")
	if name == "zedhub" {
		service, state = "zedhubd.service", "agent"
	}
	units := service
	if name == "zedhub-controller" {
		units += " zedhub-controller-backup.timer"
	}
	var binaries []string
	for i := range cfg.Contents {
		c := &cfg.Contents[i]
		if c.Info.Mode == 0 || c.Info.Mode&0o7022 != 0 || c.Info.Owner != "root" || c.Info.Group != "root" {
			return cfg, errors.New("unsafe package file metadata")
		}
		var b []byte
		var err error
		switch {
		case strings.HasPrefix(c.Dst, "/usr/bin/"):
			file, ok := files["linux-"+arch+"/"+path.Base(c.Dst)]
			if !ok {
				return cfg, fmt.Errorf("build manifest lacks linux-%s/%s", arch, path.Base(c.Dst))
			}
			info, infoErr := binaryInfo(file)
			if infoErr != nil {
				return cfg, infoErr
			}
			settings := make(map[string]string)
			for _, s := range info.Settings {
				settings[s.Key] = s.Value
			}
			expectedArch := arch
			if arch == "armv7" {
				expectedArch = "arm"
			}
			if info.GoVersion != pinnedGo || settings["GOOS"] != "linux" || settings["GOARCH"] != expectedArch || settings["CGO_ENABLED"] != "0" || (arch == "armv7" && !strings.HasPrefix(settings["GOARM"], "7")) {
				return cfg, fmt.Errorf("binary target mismatch for %s", c.Dst)
			}
			b, err = readFile(file)
			if err == nil && !bytes.Contains(b, []byte(version)) {
				err = fmt.Errorf("%s does not hold the package version (PG-64)", c.Dst)
			}
			if err == nil && name == "zedhub-controller" && !strings.HasPrefix(version, "0.0.0~dev.") {
				err = requireConsole(b)
			}
			binaries = append(binaries, file)
		case strings.HasPrefix(c.Dst, "/usr/lib/systemd/system/"):
			b, err = textFile("deploy/systemd/" + path.Base(c.Dst))
			if name == "zedhub" {
				b = bytes.ReplaceAll(b, []byte("/usr/local/bin/zedhubd"), []byte("/usr/bin/zedhubd"))
			}
		case c.Dst == "/etc/zedhub/controller.env":
			b, err = textFile("deploy/package/controller.env")
		default:
			return cfg, fmt.Errorf("unexpected configured file %s", c.Dst)
		}
		if err != nil {
			return cfg, err
		}
		c.Src, err = stageFile(work, c.Dst, b)
		if err != nil {
			return cfg, err
		}
	}
	texts, err := licenses(binaries)
	if err != nil {
		return cfg, err
	}
	npmTexts, err := consoleLicenses(binaries, consoleLock, filepath.FromSlash("console/node_modules"))
	if err != nil {
		return cfg, err
	}
	maps.Copy(texts, npmTexts)
	license, err := textFile("LICENSE")
	if err != nil {
		return cfg, err
	}
	texts["../LICENSE"] = license
	readme := fmt.Sprintf("Zedhub %s (%s, Linux %s)\n\nNo signed release exists yet.\n\n", version, name, arch)
	readme += "Files below usr/ and etc/ belong at /usr/ and /etc/. The service is not started or enabled on installation.\nConfigure /etc/zedhub with root-owned 0600 files, then enable " + service + " explicitly.\nState: /var/lib/zedhub/" + state + " (root, 0700). Removal and purge preserve keys, certificates and state.\nSee docs/DEVOPS/05-LINUX-INSTALLATION.md in the matching source checkout.\n"
	texts["../README"] = []byte(readme)
	for suffix, b := range texts {
		dst := path.Clean("/usr/share/doc/" + name + "/licenses/" + suffix)
		src, err := stageFile(work, dst, b)
		if err != nil {
			return cfg, err
		}
		cfg.Contents = append(cfg.Contents, content{Src: src, Dst: dst, Info: fileInfo{Mode: modes.DocumentMode, Owner: modes.Owner, Group: modes.Group}})
	}
	dirs := map[string]bool{"/etc": true, "/etc/zedhub": true}
	for _, c := range cfg.Contents {
		for dir := path.Dir(c.Dst); dir != "/"; dir = path.Dir(dir) {
			dirs[dir] = true
		}
	}
	for dir := range dirs {
		cfg.Contents = append(cfg.Contents, content{Dst: dir, Type: "dir", Info: fileInfo{Mode: modes.DirectoryMode, Owner: modes.Owner, Group: modes.Group}})
	}
	sort.Slice(cfg.Contents, func(i, j int) bool { return cfg.Contents[i].Dst < cfg.Contents[j].Dst })
	for i := range cfg.Contents {
		cfg.Contents[i].Info.MTime = epoch.Format(time.RFC3339)
	}
	for hook, file := range cfg.Scripts {
		b, err := textFile("deploy/package/" + hook + ".sh")
		if err != nil {
			return cfg, err
		}
		b = []byte(strings.NewReplacer("@SERVICE@", service, "@UNITS@", units, "@STATE@", state, "@PACKAGE@", name).Replace(string(b)))
		full := filepath.Join(work, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return cfg, err
		}
		if err := os.WriteFile(full, b, 0o600); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func requireConsole(binary []byte) error {
	files := console.Files()
	if _, err := console.New(files); err != nil {
		return fmt.Errorf("release requires a complete console: %w", err)
	}
	// ADR-215: checking the checkout alone could accept an older placeholder binary.
	return fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || name == "placeholder.html" {
			return nil
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		if !bytes.Contains(binary, data) {
			return fmt.Errorf("controller binary lacks console asset %s; rebuild with ZEDHUB_RELEASE=1", name)
		}
		return nil
	})
}

func writeTar(name string, items []content, epoch time.Time) (err error) {
	f, err := os.Create(name) // #nosec G304 -- build tool: writes only inside the package folder the caller chose.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	gz, err := newGzip(f, epoch)
	if err != nil {
		return err
	}
	return errors.Join(writeEntries(gz, items, epoch), gz.Close())
}

// newGzip writes no host name, file name or build time.
func newGzip(w io.Writer, epoch time.Time) (*gzip.Writer, error) {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gz.ModTime, gz.OS = epoch, 255
	return gz, nil
}

func writeEntries(w io.Writer, items []content, epoch time.Time) (err error) {
	tw := tar.NewWriter(w)
	for _, c := range items {
		h := &tar.Header{Name: strings.TrimPrefix(c.Dst, "/"), Mode: int64(c.Info.Mode), Uid: 0, Gid: 0, Uname: c.Info.Owner, Gname: c.Info.Group, ModTime: epoch, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		var b []byte
		if c.Type == "dir" {
			h.Typeflag, h.Name = tar.TypeDir, h.Name+"/"
		} else {
			b, err = readFile(c.Src)
			if err != nil {
				break
			}
			h.Size = int64(len(b))
		}
		if err = tw.WriteHeader(h); err != nil {
			break
		}
		if _, err = tw.Write(b); err != nil {
			break
		}
	}
	return errors.Join(err, tw.Close())
}

// withoutSystemFolders drops the folders of the system. An rpm that owns /usr/bin
// conflicts with the package "filesystem" of Fedora, which gives it another mode.
func withoutSystemFolders(items []content) []content {
	var kept []content
	for _, c := range items {
		if c.Type != "dir" || strings.HasPrefix(c.Dst, "/usr/share/doc/") || c.Dst == "/etc/zedhub" {
			kept = append(kept, c)
		}
	}
	return kept
}

func writeYAML(name string, v any) error {
	b, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(name, b, 0o600)
}

func build(input, output, nfpm string) error {
	if runtime.Version() != pinnedGo {
		return fmt.Errorf("require %s, found %s", pinnedGo, runtime.Version())
	}
	input, err := filepath.Abs(input)
	if err != nil {
		return err
	}
	output, err = filepath.Abs(output)
	if err != nil {
		return err
	}
	nfpm, err = filepath.Abs(nfpm)
	if err != nil {
		return err
	}
	info, err := binaryInfo(nfpm)
	if err != nil || info.Main.Path != "github.com/goreleaser/nfpm/v2" || info.Main.Version != "v2.49.2" {
		return errors.New("missing pinned nfpm github.com/goreleaser/nfpm/v2 v2.49.2")
	}
	if info.GoVersion != pinnedGo {
		return fmt.Errorf("nfpm must be built with %s; found %s", pinnedGo, info.GoVersion)
	}
	version, revision, epoch, err := sourceVersion(input)
	if err != nil {
		return err
	}
	files, err := verifyManifest(input, version)
	if err != nil {
		return err
	}
	if err := os.Setenv("SOURCE_DATE_EPOCH", strconv.FormatInt(epoch.Unix(), 10)); err != nil {
		return err
	}
	if err := os.MkdirAll(output, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(output)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("package output directory must be empty")
	}
	work, err := os.MkdirTemp(filepath.Dir(output), ".zedhub-package-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	var sums []string
	for _, name := range []string{"zedhub", "zedhub-controller", "zedhub-relay"} {
		arches := []string{"amd64", "arm64"}
		if name == "zedhub" {
			arches = append(arches, "armv7")
		}
		for _, arch := range arches {
			stageDir := filepath.Join(work, name+"-"+arch)
			if err := os.Mkdir(stageDir, 0o700); err != nil {
				return err
			}
			cfg, err := stage(stageDir, name, arch, version, epoch, files)
			if err != nil {
				return err
			}
			configFile := filepath.Join(stageDir, "nfpm.yaml")
			rpmFile := filepath.Join(stageDir, "nfpm-rpm.yaml")
			rpm := cfg
			rpm.Contents = withoutSystemFolders(cfg.Contents)
			if err := errors.Join(writeYAML(configFile, cfg), writeYAML(rpmFile, rpm)); err != nil {
				return err
			}
			stem := name + "_" + version + "_linux_" + arch
			formats := []string{"deb", "rpm", "tar.gz"}
			if name != "zedhub" {
				formats = append(formats, "image.tar") // ADR-222: the agent has no image.
			}
			for _, format := range formats {
				file := filepath.Join(output, stem+"."+format)
				switch format {
				case "tar.gz":
					err = writeTar(file, cfg.Contents, epoch)
				case "image.tar":
					err = writeImage(file, name, arch, version, revision, epoch, cfg.Contents)
				default:
					config := configFile
					if format == "rpm" {
						config = rpmFile
					}
					_, err = command(stageDir, nfpm, "package", "--config", config, "--packager", format, "--target", file)
				}
				if err != nil {
					return err
				}
				data, err := readFile(file)
				if err != nil {
					return err
				}
				sums = append(sums, fmt.Sprintf("%x  %s", sha256.Sum256(data), filepath.Base(file)))
				fmt.Println("built", filepath.Base(file))
			}
			var binaries []string
			for _, c := range cfg.Contents {
				if strings.HasPrefix(c.Dst, "/usr/bin/") {
					binaries = append(binaries, c.Src)
				}
			}
			cache, err := command("", "go", "env", "GOMODCACHE")
			if err != nil {
				return err
			}
			sbom, err := release.GenerateArtifactSBOMWithConsole(version, binaries, strings.TrimSpace(string(cache)), consoleLock)
			if err != nil {
				return err
			}
			// ADR-222: full license texts are required above; SPDX IDs are not guessed.
			if err := release.VerifyArtifactSBOMWithConsole(sbom, version, binaries, strings.TrimSpace(string(cache)), consoleLock, true); err != nil {
				return err
			}
			sbomName := stem + ".cdx.json"
			if err := os.WriteFile(filepath.Join(output, sbomName), sbom, 0o600); err != nil {
				return err
			}
			sums = append(sums, fmt.Sprintf("%x  %s", sha256.Sum256(sbom), sbomName))
		}
	}
	winName, winData, built, err := packageWindowsZip(input, output, version, epoch, files, "", os.Stderr)
	if err != nil {
		return err
	}
	if built {
		sums = append(sums, fmt.Sprintf("%x  %s", sha256.Sum256(winData), winName))
		fmt.Println("built", winName)
	}
	sort.Slice(sums, func(i, j int) bool { return sums[i][66:] < sums[j][66:] })
	return os.WriteFile(filepath.Join(output, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o600)
}
