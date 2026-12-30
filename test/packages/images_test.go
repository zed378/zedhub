package packages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	ociIndexMediaType    = "application/vnd.oci.image.index.v1+json"
	ociManifestMediaType = "application/vnd.oci.image.manifest.v1+json"
	ociConfigMediaType   = "application/vnd.oci.image.config.v1+json"
	ociLayerMediaType    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

var (
	tmpfsSizePattern  = regexp.MustCompile(`^[1-9][0-9]*[kKmMgG]?$`)
	logSizePattern    = regexp.MustCompile(`^[1-9][0-9]*[kKmMgG]$`)
	versionRefPattern = regexp.MustCompile(`\$\{ZEDHUB_VERSION:\?[^}]+\}`)
)

type ociLayout struct {
	ImageLayoutVersion string `json:"imageLayoutVersion"`
}

type ociPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *ociPlatform      `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ociIndex struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Manifests     []ociDescriptor `json:"manifests"`
}

type ociManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

type dockerManifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type ociRootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type ociRuntimeConfig struct {
	User       string            `json:"User"`
	WorkingDir string            `json:"WorkingDir"`
	Entrypoint []string          `json:"Entrypoint"`
	StopSignal string            `json:"StopSignal"`
	Labels     map[string]string `json:"Labels"`
}

type ociImageConfig struct {
	Created      string           `json:"created"`
	Architecture string           `json:"architecture"`
	OS           string           `json:"os"`
	Config       ociRuntimeConfig `json:"config"`
	RootFS       ociRootFS        `json:"rootfs"`
}

type image struct {
	role    string
	arch    string
	version string
	tag     string
	name    string
	created time.Time
	config  ociImageConfig
	layers  map[string]member
	blobs   map[string][]byte
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func parseSHA256Digest(s string) (string, bool) {
	hexDigest, ok := strings.CutPrefix(s, "sha256:")
	if !ok || !isLowerHex(hexDigest, 64) {
		return "", false
	}
	return hexDigest, true
}

func readGzipStrict(data []byte, limit int64) ([]byte, error) {
	br := bytes.NewReader(data)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, err
	}
	gz.Multistream(false)
	out, err := bounded(gz, limit)
	closeErr := gz.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	// bytes.Reader implements io.ByteReader so gzip reads without over-buffering.
	if br.Len() != 0 {
		return nil, errors.New("trailing data after gzip stream")
	}
	return out, nil
}

func readImage(data []byte) (image, error) {
	var img image
	if len(data) > maxArchive {
		return img, errors.New("image archive size limit")
	}
	entries, err := readTar(bytes.NewReader(data))
	if err != nil {
		return img, err
	}
	blobs := make(map[string][]byte)
	var mtime int64
	hasMtime := false
	for name, m := range entries {
		if m.uid != 0 || m.gid != 0 || (m.user != "" && m.user != "root") || (m.group != "" && m.group != "root") {
			return img, errors.New("image entry must be owned by root")
		}
		if m.mode&0o7022 != 0 {
			return img, errors.New("image entry has unsafe mode")
		}
		if !hasMtime {
			mtime, hasMtime = m.mtime, true
		} else if m.mtime != mtime {
			return img, errors.New("inconsistent image tar timestamps")
		}
		switch name {
		case "blobs", "blobs/sha256":
			if !m.dir || m.mode != 0o755 {
				return img, errors.New("invalid image directory entry")
			}
		case "oci-layout", "index.json", "manifest.json":
			if m.dir || m.mode != 0o644 {
				return img, errors.New("invalid image metadata entry")
			}
		default:
			hexDigest, ok := strings.CutPrefix(name, "blobs/sha256/")
			if !ok || m.dir || m.mode != 0o644 || !isLowerHex(hexDigest, 64) {
				return img, errors.New("unexpected image tar entry")
			}
			sum := fmt.Sprintf("%x", sha256.Sum256(m.data))
			if sum != hexDigest {
				return img, errors.New("image blob digest mismatch")
			}
			blobs[hexDigest] = m.data
		}
	}
	for _, req := range []string{"blobs", "blobs/sha256", "oci-layout", "index.json", "manifest.json"} {
		if _, ok := entries[req]; !ok {
			return img, errors.New("image missing required entry")
		}
	}
	if len(blobs) != 3 {
		return img, errors.New("image must contain exactly three blobs")
	}

	var layout ociLayout
	if err := decodeStrictJSON(entries["oci-layout"].data, &layout); err != nil {
		return img, err
	}
	if layout.ImageLayoutVersion != "1.0.0" {
		return img, errors.New("invalid oci-layout version")
	}

	var idx ociIndex
	if err := decodeStrictJSON(entries["index.json"].data, &idx); err != nil {
		return img, err
	}
	if idx.SchemaVersion != 2 || idx.MediaType != ociIndexMediaType || len(idx.Manifests) != 1 {
		return img, errors.New("invalid image index")
	}
	desc := idx.Manifests[0]
	manifestHex, ok := parseSHA256Digest(desc.Digest)
	if !ok || desc.MediaType != ociManifestMediaType {
		return img, errors.New("invalid image manifest descriptor")
	}
	manifestBlob, ok := blobs[manifestHex]
	if !ok || desc.Size != int64(len(manifestBlob)) {
		return img, errors.New("image manifest descriptor mismatch")
	}
	if desc.Platform == nil || desc.Platform.OS != "linux" || (desc.Platform.Architecture != "amd64" && desc.Platform.Architecture != "arm64") {
		return img, errors.New("invalid image platform")
	}
	if len(desc.Annotations) != 2 {
		return img, errors.New("invalid image index annotations")
	}
	name, okName := desc.Annotations["io.containerd.image.name"]
	tag, okTag := desc.Annotations["org.opencontainers.image.ref.name"]
	if !okName || !okTag || tag == "" || strings.ContainsAny(tag, "~/\\ \n\r:") {
		return img, errors.New("invalid image index annotation values")
	}
	// AB-23: localhost/ prevents a registry from substituting a foreign image.
	rest, ok := strings.CutPrefix(name, "localhost/")
	if !ok {
		return img, errors.New("image name must start with localhost/")
	}
	roleName, imgTag, ok := strings.Cut(rest, ":")
	if !ok || (roleName != "zedhub-controller" && roleName != "zedhub-relay") || imgTag != tag {
		return img, errors.New("invalid image name or tag")
	}

	var manifest ociManifest
	if err := decodeStrictJSON(manifestBlob, &manifest); err != nil {
		return img, err
	}
	if manifest.SchemaVersion != 2 || manifest.MediaType != ociManifestMediaType || len(manifest.Layers) != 1 {
		return img, errors.New("invalid image manifest")
	}
	configHex, ok := parseSHA256Digest(manifest.Config.Digest)
	if !ok || manifest.Config.MediaType != ociConfigMediaType || manifest.Config.Platform != nil || len(manifest.Config.Annotations) != 0 {
		return img, errors.New("invalid image config descriptor")
	}
	configBlob, ok := blobs[configHex]
	if !ok || manifest.Config.Size != int64(len(configBlob)) {
		return img, errors.New("image config descriptor mismatch")
	}
	layerDesc := manifest.Layers[0]
	layerHex, ok := parseSHA256Digest(layerDesc.Digest)
	if !ok || layerDesc.MediaType != ociLayerMediaType || layerDesc.Platform != nil || len(layerDesc.Annotations) != 0 {
		return img, errors.New("invalid image layer descriptor")
	}
	layerBlob, ok := blobs[layerHex]
	if !ok || layerDesc.Size != int64(len(layerBlob)) {
		return img, errors.New("image layer descriptor mismatch")
	}
	if manifestHex == configHex || manifestHex == layerHex || configHex == layerHex {
		return img, errors.New("image blobs must be distinct")
	}

	var dockerManifest []dockerManifestEntry
	if err := decodeStrictJSON(entries["manifest.json"].data, &dockerManifest); err != nil {
		return img, err
	}
	if len(dockerManifest) != 1 {
		return img, errors.New("invalid docker manifest")
	}
	dm := dockerManifest[0]
	if dm.Config != "blobs/sha256/"+configHex || !reflect.DeepEqual(dm.RepoTags, []string{name}) || !reflect.DeepEqual(dm.Layers, []string{"blobs/sha256/" + layerHex}) {
		return img, errors.New("docker manifest mismatch")
	}

	var cfg ociImageConfig
	if err := decodeStrictJSON(configBlob, &cfg); err != nil {
		return img, err
	}
	created, err := time.Parse(time.RFC3339, cfg.Created)
	if err != nil || !strings.HasSuffix(cfg.Created, "Z") || created.UTC().Format(time.RFC3339) != cfg.Created {
		return img, errors.New("invalid image created timestamp")
	}
	if mtime != created.Unix() {
		return img, errors.New("image tar timestamp does not match created time")
	}
	if cfg.OS != "linux" || cfg.Architecture != desc.Platform.Architecture {
		return img, errors.New("image config platform mismatch")
	}
	if cfg.RootFS.Type != "layers" || len(cfg.RootFS.DiffIDs) != 1 {
		return img, errors.New("invalid image rootfs")
	}
	if cfg.Config.User != "0:0" || cfg.Config.WorkingDir != "/" || !reflect.DeepEqual(cfg.Config.Entrypoint, []string{"/usr/bin/" + roleName}) || cfg.Config.StopSignal != "SIGTERM" {
		return img, errors.New("invalid image runtime config")
	}
	labels := cfg.Config.Labels
	if len(labels) != 4 {
		return img, errors.New("invalid image label set")
	}
	title, okTitle := labels["org.opencontainers.image.title"]
	version, okVersion := labels["org.opencontainers.image.version"]
	revision, okRev := labels["org.opencontainers.image.revision"]
	licenses, okLic := labels["org.opencontainers.image.licenses"]
	if !okTitle || !okVersion || !okRev || !okLic {
		return img, errors.New("missing required image label")
	}
	if strings.TrimSpace(title) == "" || version == "" || strings.ContainsAny(version, "/\\ \n\r:") || !isLowerHex(revision, 40) || licenses != "Apache-2.0" {
		return img, errors.New("invalid image label value")
	}
	if strings.ReplaceAll(version, "~", "-") != tag {
		return img, errors.New("image tag does not match version")
	}

	rawLayer, err := readGzipStrict(layerBlob, maxArchive)
	if err != nil {
		return img, err
	}
	diffID := fmt.Sprintf("sha256:%x", sha256.Sum256(rawLayer))
	if cfg.RootFS.DiffIDs[0] != diffID {
		return img, errors.New("image layer diff_id mismatch")
	}
	layers, err := readTar(bytes.NewReader(rawLayer))
	if err != nil {
		return img, err
	}
	binPath := "usr/bin/" + roleName
	docPrefix := "usr/share/doc/" + roleName + "/"
	readmePath := docPrefix + "README"
	bin, ok := layers[binPath]
	if !ok || bin.dir || bin.mode != 0o755 {
		return img, errors.New("image layer missing role binary")
	}
	allowedDirs := make(map[string]bool)
	for entryName, m := range layers {
		if m.uid != 0 || m.gid != 0 || (m.user != "" && m.user != "root") || (m.group != "" && m.group != "root") {
			return img, errors.New("image layer entry must be owned by root")
		}
		if m.mode&0o7022 != 0 || m.mtime != created.Unix() {
			return img, errors.New("image layer entry has unsafe metadata")
		}
		if m.dir {
			if m.mode != 0o755 {
				return img, errors.New("image layer directory has unsafe mode")
			}
			continue
		}
		switch {
		case entryName == binPath:
			if m.mode != 0o755 {
				return img, errors.New("image layer binary has unsafe mode")
			}
		case strings.HasPrefix(entryName, docPrefix) && entryName != readmePath:
			if m.mode != 0o644 {
				return img, errors.New("image layer document has unsafe mode")
			}
		default:
			return img, errors.New("unexpected image layer file")
		}
		for d := path.Dir(entryName); d != "."; d = path.Dir(d) {
			allowedDirs[d] = true
		}
	}
	for entryName, m := range layers {
		if m.dir && !allowedDirs[entryName] {
			return img, errors.New("unexpected image layer directory")
		}
	}

	return image{
		role:    roleName,
		arch:    desc.Platform.Architecture,
		version: version,
		tag:     tag,
		name:    name,
		created: created,
		config:  cfg,
		layers:  layers,
		blobs:   blobs,
	}, nil
}

func readImageFile(t *testing.T, name string) image {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	data, err := bounded(f, maxArchive)
	if err != nil {
		t.Fatal(err)
	}
	img, err := readImage(data)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func gitOutput(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestAB20_ImageContentsAndConfig(t *testing.T) {
	dir := packageDir(t)
	commit := gitOutput(t, "rev-parse", "--verify", "HEAD")
	epoch, err := strconv.ParseInt(gitOutput(t, "show", "-s", "--format=%ct", "HEAD"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range roles {
		if r.name != "zedhub-controller" && r.name != "zedhub-relay" {
			continue
		}
		for _, arch := range r.arches {
			tarMatches, err := filepath.Glob(filepath.Join(dir, r.name+"_*_linux_"+arch+".tar.gz"))
			if err != nil || len(tarMatches) != 1 {
				t.Fatal("expected exactly one role tarball")
			}
			tarFile := tarMatches[0]
			version := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(tarFile), r.name+"_"), "_linux_"+arch+".tar.gz")
			if version == "" || strings.ContainsAny(version, "/\\ \n\r") {
				t.Fatal("invalid artifact version")
			}
			imgFile := filepath.Join(dir, r.name+"_"+version+"_linux_"+arch+".image.tar")
			t.Run(filepath.Base(imgFile), func(t *testing.T) {
				img := readImageFile(t, imgFile)
				wantTag := strings.ReplaceAll(version, "~", "-")
				if img.role != r.name || img.arch != arch || img.version != version || img.tag != wantTag || img.name != "localhost/"+r.name+":"+wantTag {
					t.Error("image identity mismatch")
				}
				if img.created.Unix() != epoch {
					t.Error("image created timestamp differs from commit timestamp")
				}
				if img.config.Config.Labels["org.opencontainers.image.revision"] != commit {
					t.Error("image revision label differs from HEAD")
				}

				tarball := readArchive(t, tarFile)
				want := make(map[string]member)
				binPath := "usr/bin/" + r.name
				bin, ok := tarball.files[binPath]
				if !ok {
					t.Fatal("tarball missing role binary")
				}
				want[binPath] = bin
				docPrefix := "usr/share/doc/" + r.name + "/"
				readmePath := docPrefix + "README"
				for name, m := range tarball.files {
					if strings.HasPrefix(name, docPrefix) && name != readmePath {
						want[name] = m
					}
				}
				for name := range want {
					for d := path.Dir(name); d != "."; d = path.Dir(d) {
						if _, exists := want[d]; !exists {
							want[d] = member{name: d, mode: 0o755, uid: 0, gid: 0, mtime: epoch, dir: true}
						}
					}
				}
				if len(img.layers) != len(want) {
					t.Errorf("layer entry count = %d, want %d", len(img.layers), len(want))
				}
				for name, expected := range want {
					got, ok := img.layers[name]
					if !ok {
						t.Error("layer missing expected entry")
						continue
					}
					if got.dir != expected.dir || got.mode != expected.mode || got.uid != 0 || got.gid != 0 || got.mtime != epoch {
						t.Error("layer entry metadata mismatch")
					}
					if !expected.dir && !bytes.Equal(got.data, expected.data) {
						t.Error("layer entry content mismatch")
					}
				}
				for name := range img.layers {
					if _, ok := want[name]; !ok {
						t.Error("unexpected layer entry")
					}
				}
			})
		}
	}
}

func TestAB21_ImagesExcludeSecrets(t *testing.T) {
	dir := packageDir(t)
	for _, r := range roles {
		if r.name != "zedhub-controller" && r.name != "zedhub-relay" {
			continue
		}
		for _, arch := range r.arches {
			matches, err := filepath.Glob(filepath.Join(dir, r.name+"_*_linux_"+arch+".image.tar"))
			if err != nil || len(matches) != 1 {
				t.Fatal("expected exactly one role image")
			}
			t.Run(filepath.Base(matches[0]), func(t *testing.T) {
				img := readImageFile(t, matches[0])
				checkNoSecrets(t, img.layers)
				for _, blob := range img.blobs {
					if hasPrivateKeyPEM(blob) {
						t.Error("private key material found in image blob")
					}
				}
			})
		}
	}
}

type tarSpec struct {
	name     string
	typeflag byte
	linkname string
	mode     int64
	uid, gid int
	mtime    time.Time
	body     []byte
}

func buildTarBytes(t *testing.T, items []tarSpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, item := range items {
		name := item.name
		if item.typeflag == tar.TypeDir && !strings.HasSuffix(name, "/") {
			name += "/"
		}
		h := &tar.Header{
			Name:     name,
			Mode:     item.mode,
			Uid:      item.uid,
			Gid:      item.gid,
			Uname:    "root",
			Gname:    "root",
			ModTime:  item.mtime,
			Typeflag: item.typeflag,
			Linkname: item.linkname,
			Size:     int64(len(item.body)),
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if item.typeflag == tar.TypeReg && len(item.body) > 0 {
			if _, err := tw.Write(item.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipBytes(t *testing.T, data []byte, mtime time.Time) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	gz.ModTime = mtime
	gz.OS = 255
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type syntheticSpec struct {
	role          string
	arch          string
	version       string
	revision      string
	created       time.Time
	imgName       string
	user          string
	extraEnv      []string
	secondManif   bool
	wrongSize     bool
	wrongDiffID   bool
	flipLayerByte bool
	flipCfgByte   bool
	extraTarEntry bool
	linkTarEntry  bool
}

func syntheticImage(t *testing.T, mutate func(*syntheticSpec)) []byte {
	t.Helper()
	revision := strings.Repeat("a", 40)
	version := "0.0.0~dev." + revision
	tag := strings.ReplaceAll(version, "~", "-")
	spec := syntheticSpec{
		role:     "zedhub-relay",
		arch:     "amd64",
		version:  version,
		revision: revision,
		created:  time.Unix(1700000000, 0).UTC(),
		imgName:  "localhost/zedhub-relay:" + tag,
		user:     "0:0",
	}
	if mutate != nil {
		mutate(&spec)
	}
	layerTag := strings.ReplaceAll(spec.version, "~", "-")
	rawLayer := buildTarBytes(t, []tarSpec{
		{name: "usr", typeflag: tar.TypeDir, mode: 0o755, mtime: spec.created},
		{name: "usr/bin", typeflag: tar.TypeDir, mode: 0o755, mtime: spec.created},
		{name: "usr/bin/" + spec.role, typeflag: tar.TypeReg, mode: 0o755, mtime: spec.created, body: []byte("synthetic binary")},
		{name: "usr/share", typeflag: tar.TypeDir, mode: 0o755, mtime: spec.created},
		{name: "usr/share/doc", typeflag: tar.TypeDir, mode: 0o755, mtime: spec.created},
		{name: "usr/share/doc/" + spec.role, typeflag: tar.TypeDir, mode: 0o755, mtime: spec.created},
		{name: "usr/share/doc/" + spec.role + "/LICENSE", typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: []byte("synthetic license")},
	})
	diffID := fmt.Sprintf("sha256:%x", sha256.Sum256(rawLayer))
	if spec.wrongDiffID {
		diffID = "sha256:" + strings.Repeat("b", 64)
	}
	layerBlob := gzipBytes(t, rawLayer, spec.created)
	layerHex := fmt.Sprintf("%x", sha256.Sum256(layerBlob))
	layerSize := int64(len(layerBlob))
	if spec.wrongSize {
		layerSize++
	}

	var configBlob []byte
	if len(spec.extraEnv) > 0 {
		// Include an unapproved Env field while keeping digests consistent.
		configBlob = mustJSON(t, map[string]any{
			"created":      spec.created.Format(time.RFC3339),
			"architecture": spec.arch,
			"os":           "linux",
			"config": map[string]any{
				"User":       spec.user,
				"WorkingDir": "/",
				"Entrypoint": []string{"/usr/bin/" + spec.role},
				"StopSignal": "SIGTERM",
				"Env":        spec.extraEnv,
				"Labels": map[string]string{
					"org.opencontainers.image.title":    spec.role,
					"org.opencontainers.image.version":  spec.version,
					"org.opencontainers.image.revision": spec.revision,
					"org.opencontainers.image.licenses": "Apache-2.0",
				},
			},
			"rootfs": map[string]any{
				"type":     "layers",
				"diff_ids": []string{diffID},
			},
		})
	} else {
		configBlob = mustJSON(t, ociImageConfig{
			Created:      spec.created.Format(time.RFC3339),
			Architecture: spec.arch,
			OS:           "linux",
			Config: ociRuntimeConfig{
				User:       spec.user,
				WorkingDir: "/",
				Entrypoint: []string{"/usr/bin/" + spec.role},
				StopSignal: "SIGTERM",
				Labels: map[string]string{
					"org.opencontainers.image.title":    spec.role,
					"org.opencontainers.image.version":  spec.version,
					"org.opencontainers.image.revision": spec.revision,
					"org.opencontainers.image.licenses": "Apache-2.0",
				},
			},
			RootFS: ociRootFS{
				Type:    "layers",
				DiffIDs: []string{diffID},
			},
		})
	}
	configHex := fmt.Sprintf("%x", sha256.Sum256(configBlob))

	manifestBlob := mustJSON(t, ociManifest{
		SchemaVersion: 2,
		MediaType:     ociManifestMediaType,
		Config: ociDescriptor{
			MediaType: ociConfigMediaType,
			Digest:    "sha256:" + configHex,
			Size:      int64(len(configBlob)),
		},
		Layers: []ociDescriptor{{
			MediaType: ociLayerMediaType,
			Digest:    "sha256:" + layerHex,
			Size:      layerSize,
		}},
	})
	manifestHex := fmt.Sprintf("%x", sha256.Sum256(manifestBlob))

	desc := ociDescriptor{
		MediaType: ociManifestMediaType,
		Digest:    "sha256:" + manifestHex,
		Size:      int64(len(manifestBlob)),
		Platform:  &ociPlatform{OS: "linux", Architecture: spec.arch},
		Annotations: map[string]string{
			"io.containerd.image.name":          spec.imgName,
			"org.opencontainers.image.ref.name": layerTag,
		},
	}
	manifests := []ociDescriptor{desc}
	if spec.secondManif {
		manifests = append(manifests, desc)
	}
	indexBlob := mustJSON(t, ociIndex{
		SchemaVersion: 2,
		MediaType:     ociIndexMediaType,
		Manifests:     manifests,
	})
	dockerBlob := mustJSON(t, []dockerManifestEntry{{
		Config:   "blobs/sha256/" + configHex,
		RepoTags: []string{spec.imgName},
		Layers:   []string{"blobs/sha256/" + layerHex},
	}})

	if spec.flipLayerByte {
		layerBlob[len(layerBlob)/2] ^= 1
	}
	if spec.flipCfgByte {
		configBlob[len(configBlob)/2] ^= 1
	}

	items := []tarSpec{
		{name: "blobs", typeflag: tar.TypeDir, mode: 0o755, mtime: spec.created},
		{name: "blobs/sha256", typeflag: tar.TypeDir, mode: 0o755, mtime: spec.created},
		{name: "blobs/sha256/" + configHex, typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: configBlob},
		{name: "blobs/sha256/" + layerHex, typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: layerBlob},
		{name: "blobs/sha256/" + manifestHex, typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: manifestBlob},
		{name: "index.json", typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: indexBlob},
		{name: "manifest.json", typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: dockerBlob},
		{name: "oci-layout", typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
	}
	if spec.extraTarEntry {
		items = append(items, tarSpec{name: "extra", typeflag: tar.TypeReg, mode: 0o644, mtime: spec.created, body: []byte("unexpected")})
	}
	if spec.linkTarEntry {
		items = append(items, tarSpec{name: "link", typeflag: tar.TypeSymlink, linkname: "oci-layout", mode: 0o777, mtime: spec.created})
	}
	return buildTarBytes(t, items)
}

func TestAB23_ImageRefusesChangedBlob(t *testing.T) {
	valid := syntheticImage(t, nil)
	img, err := readImage(valid)
	if err != nil {
		t.Fatalf("synthetic valid image rejected: %v", err)
	}
	if img.role != "zedhub-relay" || img.arch != "amd64" || !strings.HasPrefix(img.name, "localhost/zedhub-relay:") {
		t.Fatal("unexpected synthetic image identity")
	}

	cases := []struct {
		name   string
		mutate func(*syntheticSpec)
	}{
		{"changed_layer_byte", func(s *syntheticSpec) { s.flipLayerByte = true }},
		{"changed_config_byte", func(s *syntheticSpec) { s.flipCfgByte = true }},
		{"wrong_size", func(s *syntheticSpec) { s.wrongSize = true }},
		{"wrong_diff_id", func(s *syntheticSpec) { s.wrongDiffID = true }},
		{"extra_tar_entry", func(s *syntheticSpec) { s.extraTarEntry = true }},
		{"link_entry", func(s *syntheticSpec) { s.linkTarEntry = true }},
		{"second_manifest", func(s *syntheticSpec) { s.secondManif = true }},
		{"unknown_config_field_env", func(s *syntheticSpec) { s.extraEnv = []string{"PATH=/usr/bin"} }},
		{"user_not_0_0", func(s *syntheticSpec) { s.user = "1000:1000" }},
		{"tag_without_localhost", func(s *syntheticSpec) { s.imgName = s.role + ":" + strings.ReplaceAll(s.version, "~", "-") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := syntheticImage(t, tc.mutate)
			if _, err := readImage(data); err == nil {
				t.Fatal("readImage accepted invalid image")
			}
		})
	}
}

type composeFile struct {
	Name     string                    `yaml:"name"`
	Services map[string]composeService `yaml:"services"`
}

type composeBindOptions struct {
	CreateHostPath *bool `yaml:"create_host_path"`
}

type composeVolume struct {
	Type     string              `yaml:"type"`
	Source   string              `yaml:"source"`
	Target   string              `yaml:"target"`
	ReadOnly *bool               `yaml:"read_only,omitempty"`
	Bind     *composeBindOptions `yaml:"bind"`
}

type composeUlimits struct {
	Core *int `yaml:"core"`
}

type composeLogging struct {
	Driver  string            `yaml:"driver"`
	Options map[string]string `yaml:"options"`
}

type composeService struct {
	Image           string          `yaml:"image"`
	PullPolicy      string          `yaml:"pull_policy"`
	User            string          `yaml:"user"`
	NetworkMode     string          `yaml:"network_mode"`
	ReadOnly        *bool           `yaml:"read_only"`
	CapDrop         []string        `yaml:"cap_drop"`
	CapAdd          []string        `yaml:"cap_add"`
	SecurityOpt     []string        `yaml:"security_opt"`
	Restart         string          `yaml:"restart"`
	StopGracePeriod string          `yaml:"stop_grace_period"`
	Tmpfs           []string        `yaml:"tmpfs"`
	PidsLimit       int             `yaml:"pids_limit"`
	Ulimits         *composeUlimits `yaml:"ulimits"`
	Logging         *composeLogging `yaml:"logging"`
	Volumes         []composeVolume `yaml:"volumes"`
	Command         []string        `yaml:"command"`
}

func validateTmpfs(entries []string) error {
	if len(entries) != 1 {
		return errors.New("compose must define one tmpfs mount")
	}
	mount, optsStr, ok := strings.Cut(entries[0], ":")
	if !ok || mount != "/tmp" || optsStr == "" {
		return errors.New("compose tmpfs must mount /tmp with options")
	}
	seen := make(map[string]bool)
	hasSize := false
	for _, opt := range strings.Split(optsStr, ",") {
		if opt == "" || seen[opt] {
			return errors.New("invalid compose tmpfs option")
		}
		seen[opt] = true
		if opt == "exec" || opt == "suid" || opt == "dev" {
			return errors.New("unsafe compose tmpfs option")
		}
		if size, ok := strings.CutPrefix(opt, "size="); ok {
			if hasSize || !tmpfsSizePattern.MatchString(size) {
				return errors.New("invalid compose tmpfs size")
			}
			hasSize = true
		}
	}
	if !seen["noexec"] || !seen["nosuid"] || !seen["nodev"] || !hasSize {
		return errors.New("compose tmpfs missing required restrictions")
	}
	return nil
}

func validateCompose(data []byte, roleName, state string, wantCmd []string) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cf composeFile
	if err := dec.Decode(&cf); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing YAML document")
	}
	// Without a name both files would share the project "compose".
	if cf.Name != roleName {
		return errors.New("compose project name does not match role")
	}
	if len(cf.Services) != 1 {
		return errors.New("compose must define exactly one service")
	}
	svc, ok := cf.Services[roleName]
	if !ok {
		return errors.New("compose service name does not match role")
	}
	prefix := "localhost/" + roleName + ":${ZEDHUB_VERSION:?"
	if !strings.HasPrefix(svc.Image, prefix) || !strings.HasSuffix(svc.Image, "}") {
		return errors.New("invalid compose image reference")
	}
	msg := strings.TrimSuffix(strings.TrimPrefix(svc.Image, prefix), "}")
	if msg == "" || strings.ContainsAny(msg, "${}") {
		return errors.New("invalid compose image version requirement")
	}
	if svc.PullPolicy != "never" {
		return errors.New("compose pull_policy must be never")
	}
	if svc.User != "0:0" {
		return errors.New("compose user must be 0:0")
	}
	if svc.NetworkMode != "host" {
		return errors.New("compose network_mode must be host")
	}
	if svc.ReadOnly == nil || !*svc.ReadOnly {
		return errors.New("compose read_only must be true")
	}
	if !reflect.DeepEqual(svc.CapDrop, []string{"ALL"}) {
		return errors.New("compose must drop all capabilities")
	}
	if !reflect.DeepEqual(svc.CapAdd, []string{"NET_BIND_SERVICE"}) {
		return errors.New("compose must add only NET_BIND_SERVICE")
	}
	if !reflect.DeepEqual(svc.SecurityOpt, []string{"no-new-privileges:true"}) {
		return errors.New("compose must set no-new-privileges:true")
	}
	if svc.Restart != "unless-stopped" {
		return errors.New("compose restart must be unless-stopped")
	}
	if svc.StopGracePeriod != "25s" {
		return errors.New("compose stop_grace_period must be 25s")
	}
	if err := validateTmpfs(svc.Tmpfs); err != nil {
		return err
	}
	if svc.PidsLimit <= 0 {
		return errors.New("compose pids_limit must be positive")
	}
	if svc.Ulimits == nil || svc.Ulimits.Core == nil || *svc.Ulimits.Core != 0 {
		return errors.New("compose core ulimit must be 0")
	}
	if svc.Logging == nil || (svc.Logging.Driver != "json-file" && svc.Logging.Driver != "local") {
		return errors.New("compose must use json-file or local logging")
	}
	maxSize := svc.Logging.Options["max-size"]
	maxFile, err := strconv.Atoi(svc.Logging.Options["max-file"])
	if !logSizePattern.MatchString(maxSize) || err != nil || maxFile < 1 {
		return errors.New("compose logging must bound size and file count")
	}
	if len(svc.Volumes) != 2 {
		return errors.New("compose must define exactly two volumes")
	}
	wantVolumes := map[string]bool{
		"/etc/zedhub":              true,
		"/var/lib/zedhub/" + state: false,
	}
	seenVolumes := make(map[string]bool)
	for _, v := range svc.Volumes {
		wantRO, ok := wantVolumes[v.Target]
		if !ok || seenVolumes[v.Target] {
			return errors.New("unexpected compose volume target")
		}
		seenVolumes[v.Target] = true
		if v.Type != "bind" || v.Source != v.Target {
			return errors.New("compose volume must be an identity bind mount")
		}
		if v.Bind == nil || v.Bind.CreateHostPath == nil || *v.Bind.CreateHostPath {
			return errors.New("compose volume must disable create_host_path")
		}
		gotRO := v.ReadOnly != nil && *v.ReadOnly
		if gotRO != wantRO {
			return errors.New("compose volume read_only mismatch")
		}
	}
	if !reflect.DeepEqual(svc.Command, wantCmd) {
		return errors.New("compose command mismatch")
	}
	return nil
}

func controllerEnvOptions(t *testing.T) []string {
	t.Helper()
	data := string(source(t, "deploy/package/controller.env"))
	var found []string
	for _, line := range strings.Split(data, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		val, ok := strings.CutPrefix(line, "ZEDHUB_CONTROLLER_OPTIONS=")
		if !ok {
			t.Fatal("unexpected setting in controller.env")
		}
		unquoted, err := strconv.Unquote(val)
		if err != nil {
			t.Fatal("invalid quoting in controller.env")
		}
		found = append(found, strings.Fields(unquoted)...)
	}
	if len(found) == 0 {
		t.Fatal("missing ZEDHUB_CONTROLLER_OPTIONS in controller.env")
	}
	return found
}

func insertServiceKey(t *testing.T, text string, keyLines ...string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "network_mode:") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
			extra := make([]string, len(keyLines))
			for j, kl := range keyLines {
				extra[j] = indent + kl
			}
			out := make([]string, 0, len(lines)+len(extra))
			out = append(out, lines[:i+1]...)
			out = append(out, extra...)
			out = append(out, lines[i+1:]...)
			return strings.Join(out, "\n")
		}
	}
	t.Fatal("compose missing network_mode line")
	return ""
}

func removeServiceReadOnly(t *testing.T, text string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	indent := ""
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "network_mode:") {
			indent = line[:len(line)-len(strings.TrimLeft(line, " "))]
			break
		}
	}
	if indent == "" {
		t.Fatal("compose missing network_mode line")
	}
	target := indent + "read_only: true"
	for i, line := range lines {
		if line == target {
			out := make([]string, 0, len(lines)-1)
			out = append(out, lines[:i]...)
			out = append(out, lines[i+1:]...)
			return strings.Join(out, "\n")
		}
	}
	t.Fatal("compose missing service read_only line")
	return ""
}

func makeEtcVolumeWritable(t *testing.T, text string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	volumesIndent := -1
	itemIndent := -1
	start := -1
	for i := 0; i <= len(lines); i++ {
		if volumesIndent == -1 {
			if i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "volumes:") {
				volumesIndent = len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
			}
			continue
		}
		isItem := false
		isEnd := i == len(lines)
		if !isEnd {
			trimmed := strings.TrimSpace(lines[i])
			indent := len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				if itemIndent == -1 && strings.HasPrefix(trimmed, "- ") {
					itemIndent = indent
				}
				if itemIndent != -1 && indent == itemIndent && strings.HasPrefix(trimmed, "- ") {
					isItem = true
				} else if indent < volumesIndent || (indent == volumesIndent && !strings.HasPrefix(trimmed, "- ")) {
					isEnd = true
				}
			}
		}
		if start != -1 && (isItem || isEnd) {
			block := strings.Join(lines[start:i], "\n")
			if strings.Contains(block, "/etc/zedhub") && strings.Contains(block, "read_only: true") {
				for j := start; j < i; j++ {
					if strings.Contains(lines[j], "read_only: true") {
						lines[j] = strings.Replace(lines[j], "read_only: true", "read_only: false", 1)
						return strings.Join(lines, "\n")
					}
				}
			}
		}
		if isItem {
			start = i
		}
		if isEnd {
			break
		}
	}
	t.Fatal("compose missing read_only /etc/zedhub volume")
	return ""
}

func replaceVersionTagWithLatest(t *testing.T, text string) string {
	t.Helper()
	if !versionRefPattern.MatchString(text) {
		t.Fatal("compose missing ZEDHUB_VERSION requirement")
	}
	return versionRefPattern.ReplaceAllString(text, "latest")
}

func TestAB20_ComposeHardening(t *testing.T) {
	controllerCmd := append([]string{"serve"}, controllerEnvOptions(t)...)
	for _, tc := range []struct {
		state   string
		role    string
		wantCmd []string
	}{
		{"controller", "zedhub-controller", controllerCmd},
		{"relay", "zedhub-relay", []string{"--config", "/etc/zedhub/relay.json"}},
	} {
		t.Run(tc.state, func(t *testing.T) {
			raw := source(t, "deploy/compose/"+tc.state+".yaml")
			if err := validateCompose(raw, tc.role, tc.state, tc.wantCmd); err != nil {
				t.Fatalf("compose hardening check failed: %v", err)
			}
			text := string(raw)
			mutations := []struct {
				name   string
				mutate func(*testing.T, string) string
			}{
				{"privileged", func(t *testing.T, s string) string { return insertServiceKey(t, s, "privileged: true") }},
				{"ports", func(t *testing.T, s string) string { return insertServiceKey(t, s, "ports:", `  - "8443:8443"`) }},
				{"missing_read_only", removeServiceReadOnly},
				{"writable_etc_zedhub", makeEtcVolumeWritable},
				{"tag_latest", replaceVersionTagWithLatest},
			}
			for _, m := range mutations {
				t.Run(m.name, func(t *testing.T) {
					mutated := m.mutate(t, text)
					if mutated == text {
						t.Fatal("mutation did not change compose text")
					}
					if err := validateCompose([]byte(mutated), tc.role, tc.state, tc.wantCmd); err == nil {
						t.Fatal("validateCompose accepted mutated compose file")
					}
				})
			}
		})
	}
}
