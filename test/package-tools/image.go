package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"
)

const (
	imageIndexType    = "application/vnd.oci.image.index.v1+json"
	imageManifestType = "application/vnd.oci.image.manifest.v1+json"
	imageConfigType   = "application/vnd.oci.image.config.v1+json"
	imageLayerType    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

type imagePlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

type imageDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int               `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    *imagePlatform    `json:"platform,omitempty"`
}

type imageIndex struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Manifests     []imageDescriptor `json:"manifests"`
}

type imageManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Config        imageDescriptor   `json:"config"`
	Layers        []imageDescriptor `json:"layers"`
}

type imageRunConfig struct {
	User       string
	Entrypoint []string
	WorkingDir string
	Labels     map[string]string
	StopSignal string
}

type imageRootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type imageConfig struct {
	Created      string         `json:"created"`
	Architecture string         `json:"architecture"`
	OS           string         `json:"os"`
	Config       imageRunConfig `json:"config"`
	RootFS       imageRootFS    `json:"rootfs"`
}

// dockerManifest lets "docker load" of versions without OCI support read the file.
type dockerManifest struct {
	Config   string
	RepoTags []string
	Layers   []string
}

// imageTag returns the version in the characters that a tag allows.
func imageTag(version string) string { return strings.ReplaceAll(version, "~", "-") }

// imageContents keeps the program and its license texts. The configuration comes
// from the host, and there is no shell (ADR-222).
func imageContents(name string, items []content) ([]content, error) {
	program, docs := "/usr/bin/"+name, "/usr/share/doc/"+name
	keep := make(map[string]bool)
	for _, c := range items {
		if c.Type != "dir" && (c.Dst == program || (strings.HasPrefix(c.Dst, docs+"/") && c.Dst != docs+"/README")) {
			for dst := c.Dst; dst != "/"; dst = path.Dir(dst) {
				keep[dst] = true
			}
		}
	}
	if !keep[program] || !keep[docs+"/LICENSE"] {
		return nil, errors.New("image lacks its program or license")
	}
	var result []content
	for _, c := range items {
		if keep[c.Dst] {
			result = append(result, c)
		}
	}
	return result, nil
}

func buildImage(name, arch, version, revision string, epoch time.Time, items []content) ([]byte, error) {
	items, err := imageContents(name, items)
	if err != nil {
		return nil, err
	}
	var layer, plain bytes.Buffer
	gz, err := newGzip(&layer, epoch)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(writeEntries(io.MultiWriter(gz, &plain), items, epoch), gz.Close()); err != nil {
		return nil, err
	}

	blobs := make(map[string][]byte)
	var names []string
	add := func(mediaType string, data []byte) imageDescriptor {
		sum := fmt.Sprintf("%x", sha256.Sum256(data))
		names = append(names, "blobs/sha256/"+sum)
		blobs["blobs/sha256/"+sum] = data
		return imageDescriptor{MediaType: mediaType, Digest: "sha256:" + sum, Size: len(data)}
	}
	config, err := json.Marshal(imageConfig{
		Created:      epoch.Format(time.RFC3339),
		Architecture: arch,
		OS:           "linux",
		Config: imageRunConfig{
			User:       "0:0",
			Entrypoint: []string{"/usr/bin/" + name},
			WorkingDir: "/",
			Labels: map[string]string{
				"org.opencontainers.image.title":    name,
				"org.opencontainers.image.version":  version,
				"org.opencontainers.image.revision": revision,
				"org.opencontainers.image.licenses": "Apache-2.0",
			},
			StopSignal: "SIGTERM",
		},
		RootFS: imageRootFS{Type: "layers", DiffIDs: []string{fmt.Sprintf("sha256:%x", sha256.Sum256(plain.Bytes()))}},
	})
	if err != nil {
		return nil, err
	}
	configBlob, layerBlob := add(imageConfigType, config), add(imageLayerType, layer.Bytes())
	manifest, err := json.Marshal(imageManifest{SchemaVersion: 2, MediaType: imageManifestType, Config: configBlob, Layers: []imageDescriptor{layerBlob}})
	if err != nil {
		return nil, err
	}
	manifestBlob := add(imageManifestType, manifest)
	// No registry can answer for localhost/, so a missing image is never replaced by a foreign one.
	tag := imageTag(version)
	reference := "localhost/" + name + ":" + tag
	manifestBlob.Platform = &imagePlatform{Architecture: arch, OS: "linux"}
	manifestBlob.Annotations = map[string]string{"io.containerd.image.name": reference, "org.opencontainers.image.ref.name": tag}
	index, err := json.Marshal(imageIndex{SchemaVersion: 2, MediaType: imageIndexType, Manifests: []imageDescriptor{manifestBlob}})
	if err != nil {
		return nil, err
	}
	docker, err := json.Marshal([]dockerManifest{{Config: names[0], RepoTags: []string{reference}, Layers: []string{names[1]}}})
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	put := func(name string, dir bool, data []byte) error {
		h := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Uname: "root", Gname: "root", ModTime: epoch, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if dir {
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	err = errors.Join(put("blobs/", true, nil), put("blobs/sha256/", true, nil))
	for _, name := range names {
		err = errors.Join(err, put(name, false, blobs[name]))
	}
	err = errors.Join(err,
		put("index.json", false, index),
		put("manifest.json", false, docker),
		put("oci-layout", false, []byte(`{"imageLayoutVersion":"1.0.0"}`)),
		tw.Close())
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeImage(file, name, arch, version, revision string, epoch time.Time, items []content) error {
	data, err := buildImage(name, arch, version, revision, epoch, items)
	if err != nil {
		return err
	}
	return os.WriteFile(file, data, 0o600)
}
