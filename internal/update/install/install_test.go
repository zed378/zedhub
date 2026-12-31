package install

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/zed378/zedhub/internal/update"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	testIssuer  = "https://oidc.example.test"
	testSubject = "release-signer@example.test"
)

type syntheticAuthority struct {
	vs     *ca.VirtualSigstore
	policy update.Policy
}

func newSyntheticAuthority(t *testing.T) *syntheticAuthority {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore: %v", err)
	}
	rekorLogs := vs.RekorLogs()
	for logIDHex, logEntry := range rekorLogs {
		rawID, err := hex.DecodeString(logIDHex)
		if err != nil {
			t.Fatalf("decode rekor log id: %v", err)
		}
		copied := *logEntry
		copied.ID = rawID
		rekorLogs[logIDHex] = &copied
	}
	trustedRoot, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		vs.FulcioCertificateAuthorities(),
		nil,
		vs.TimestampingAuthorities(),
		rekorLogs,
	)
	if err != nil {
		t.Fatalf("NewTrustedRoot: %v", err)
	}
	rootJSON, err := trustedRoot.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	return &syntheticAuthority{
		vs: vs,
		policy: update.Policy{
			Issuer:          testIssuer,
			Subject:         testSubject,
			TrustedRootJSON: rootJSON,
		},
	}
}

func (a *syntheticAuthority) sign(t *testing.T, artifact []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(artifact)
	statement := fmt.Appendf(nil,
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"manifest.json","digest":{"sha256":"%s"}}],"predicateType":"https://zedhub.invalid/test-provenance/v1","predicate":{}}`,
		hex.EncodeToString(sum[:]),
	)
	entity, err := a.vs.AttestHashedRekordV2(testSubject, testIssuer, statement)
	if err != nil {
		t.Fatalf("AttestHashedRekordV2: %v", err)
	}
	vc, err := entity.VerificationContent()
	if err != nil {
		t.Fatalf("VerificationContent: %v", err)
	}
	sc, err := entity.SignatureContent()
	if err != nil {
		t.Fatalf("SignatureContent: %v", err)
	}
	rawEnv := sc.EnvelopeContent().RawEnvelope()
	payloadBytes, err := base64.StdEncoding.DecodeString(rawEnv.Payload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	sigs := make([]*protodsse.Signature, 0, len(rawEnv.Signatures))
	for _, s := range rawEnv.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			t.Fatalf("decode sig: %v", err)
		}
		sigs = append(sigs, &protodsse.Signature{Sig: sigBytes, Keyid: s.KeyID})
	}
	tlogEntries, err := entity.TlogEntries()
	if err != nil {
		t.Fatalf("TlogEntries: %v", err)
	}
	protoEntries := make([]*protorekor.TransparencyLogEntry, 0, len(tlogEntries))
	for _, entry := range tlogEntries {
		protoEntries = append(protoEntries, entry.TransparencyLogEntry())
	}
	timestamps, err := entity.Timestamps()
	if err != nil {
		t.Fatalf("Timestamps: %v", err)
	}
	rfc3161 := make([]*protocommon.RFC3161SignedTimestamp, 0, len(timestamps))
	for _, ts := range timestamps {
		rfc3161 = append(rfc3161, &protocommon.RFC3161SignedTimestamp{SignedTimestamp: ts})
	}
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: vc.Certificate().Raw},
			},
			TlogEntries: protoEntries,
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: rfc3161,
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				Payload:     payloadBytes,
				PayloadType: rawEnv.PayloadType,
				Signatures:  sigs,
			},
		},
	}
	out, err := protojson.Marshal(pb)
	if err != nil {
		t.Fatalf("protojson.Marshal: %v", err)
	}
	return out
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type fakeLock struct{ released bool }

func (l *fakeLock) Release() error {
	l.released = true
	return nil
}

type fakePkgMgr struct {
	owner string
	err   error
	calls int
}

func (p *fakePkgMgr) Owner(context.Context, string) (string, error) {
	p.calls++
	return p.owner, p.err
}

type fakeService struct {
	restarts int
	failAt   map[int]error
}

func (s *fakeService) Restart(context.Context) error {
	s.restarts++
	if err, ok := s.failAt[s.restarts]; ok {
		return err
	}
	return nil
}

type fakeProbe struct {
	versions []string
	idx      int
}

func (p *fakeProbe) Version(context.Context, string) (string, error) {
	if len(p.versions) == 0 {
		return "", ErrHealthCheck
	}
	if p.idx >= len(p.versions) {
		return p.versions[len(p.versions)-1], nil
	}
	v := p.versions[p.idx]
	p.idx++
	return v, nil
}

type osFS struct {
	symlinks map[string]bool
	failOp   func(op, p string) error
}

func newOSFS() *osFS { return &osFS{symlinks: make(map[string]bool)} }

type fakeSymlinkInfo struct{ os.FileInfo }

func (f fakeSymlinkInfo) Mode() os.FileMode { return os.ModeSymlink | 0o777 }

func (f *osFS) Lstat(p string) (os.FileInfo, error) {
	if f.failOp != nil {
		if err := f.failOp("lstat", p); err != nil {
			return nil, err
		}
	}
	if f.symlinks[filepath.Clean(p)] {
		return fakeSymlinkInfo{}, nil
	}
	return os.Lstat(p)
}

func (f *osFS) OpenRead(p string) (io.ReadCloser, error) {
	if f.failOp != nil {
		if err := f.failOp("open", p); err != nil {
			return nil, err
		}
	}
	return os.Open(p)
}

func (f *osFS) CreateExclusive(p string, mode os.FileMode) (syncWriteCloser, error) {
	if f.failOp != nil {
		if err := f.failOp("create", p); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
}

func (f *osFS) ReadFileBounded(p string, limit int64) ([]byte, error) {
	if f.failOp != nil {
		if err := f.failOp("read", p); err != nil {
			return nil, err
		}
	}
	file, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrFetch
	}
	return data, nil
}

func (f *osFS) Rename(oldPath, newPath string) error {
	if f.failOp != nil {
		if err := f.failOp("rename", newPath); err != nil {
			return err
		}
	}
	return os.Rename(oldPath, newPath)
}

func (f *osFS) Link(oldPath, newPath string) error {
	if f.failOp != nil {
		if err := f.failOp("link", newPath); err != nil {
			return err
		}
	}
	return os.Link(oldPath, newPath)
}

func (f *osFS) Remove(p string) error {
	if f.failOp != nil {
		if err := f.failOp("remove", p); err != nil {
			return err
		}
	}
	return os.Remove(p)
}

func (f *osFS) SyncDir(dir string) error {
	if f.failOp != nil {
		if err := f.failOp("syncdir", dir); err != nil {
			return err
		}
	}
	return nil
}

type testClock struct {
	t time.Time
}

func (c *testClock) now() time.Time { return c.t }
func (c *testClock) sleep(_ context.Context, d time.Duration) error {
	c.t = c.t.Add(d)
	return nil
}

func writeReleaseDir(t *testing.T, auth *syntheticAuthority, version, target string, files map[string][]byte) (string, []byte, []byte) {
	t.Helper()
	dir := t.TempDir()
	var entries []update.ManifestFile
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		entries = append(entries, update.ManifestFile{
			Component: name,
			Target:    target,
			Name:      name,
			Size:      int64(len(data)),
			SHA256:    sha256Hex(data),
		})
	}
	m := update.Manifest{
		SchemaVersion: update.ManifestSchemaVersion,
		Version:       version,
		Files:         entries,
	}
	manifestBytes, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	bundleBytes := auth.sign(t, manifestBytes)
	if err := os.WriteFile(filepath.Join(dir, manifestFileName), manifestBytes, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, bundleFileName), bundleBytes, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	return dir, manifestBytes, bundleBytes
}

func setupTargetDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"zedhubd": []byte("old-zedhubd-1.0.0"),
		"zedhub":  []byte("old-zedhub-1.0.0"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
			t.Fatalf("write old %s: %v", name, err)
		}
	}
	return dir
}

func newTestDeps(fs fileSystem, pkg *fakePkgMgr, svc *fakeService, probe *fakeProbe, clk *testClock) deps {
	return deps{
		isRoot:      func() bool { return true },
		acquireLock: func(string) (lockHandle, error) { return &fakeLock{}, nil },
		pkgMgr:      pkg,
		service:     svc,
		probe:       probe,
		fs:          fs,
		openSource: func(ctx context.Context, source string) (releaseSource, error) {
			return openSource(ctx, source, fs, nil)
		},
		now:           clk.now,
		sleep:         clk.sleep,
		healthTimeout: 2 * time.Second,
		fetchTimeout:  10 * time.Second,
	}
}

func assertFileContent(t *testing.T, p string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s = %q, want %q", p, got, want)
	}
}

// Catches: allowing an update to fetch or write files when DefaultPolicy() has no signer (SG-09).
func TestRunDefaultPolicyRefusesWithoutWriting(t *testing.T) {
	targetDir := setupTargetDir(t)
	clk := &testClock{t: time.Now()}
	svc := &fakeService{}
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, svc, &fakeProbe{versions: []string{"1.1.0"}}, clk)
	d.openSource = func(context.Context, string) (releaseSource, error) {
		t.Fatal("source must not be opened when compiled-in signer is empty")
		return nil, nil
	}

	err := runWithDeps(context.Background(), Options{
		Source:         t.TempDir(),
		TargetDir:      targetDir,
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, update.DefaultPolicy(), d)
	if !errors.Is(err, update.ErrNoReleaseIdentity) {
		t.Fatalf("err = %v, want ErrNoReleaseIdentity", err)
	}
	assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("old-zedhub-1.0.0"))
	if svc.restarts != 0 {
		t.Fatalf("restarts = %d, want 0", svc.restarts)
	}
}

// Catches: broken happy path across verify, stage, backup, swap, restart, socket confirm, and cleanup.
func TestRunAcceptedLocalDirectory(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", map[string][]byte{
		"zedhubd": []byte("new-zedhubd-1.1.0"),
		"zedhub":  []byte("new-zedhub-1.1.0"),
	})
	targetDir := setupTargetDir(t)
	clk := &testClock{t: time.Now()}
	svc := &fakeService{}
	probe := &fakeProbe{versions: []string{"1.0.0", "1.1.0"}}
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, svc, probe, clk)

	err := runWithDeps(context.Background(), Options{
		Source:         srcDir,
		TargetDir:      targetDir,
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, auth.policy, d)
	if err != nil {
		t.Fatalf("runWithDeps failed: %v", err)
	}
	assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("new-zedhubd-1.1.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("new-zedhub-1.1.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhubd.previous"), []byte("old-zedhubd-1.0.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhub.previous"), []byte("old-zedhub-1.0.0"))
	if _, err := os.Stat(filepath.Join(targetDir, journalFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal should be removed after confirmation, stat err = %v", err)
	}
	if svc.restarts != 1 {
		t.Fatalf("restarts = %d, want 1", svc.restarts)
	}
}

// Catches: installing a binary that fails SHA-256 verification after manifest verification.
func TestRunTamperedFileLeavesTargetUnchanged(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", map[string][]byte{
		"zedhubd": []byte("new-zedhubd-1.1.0"),
		"zedhub":  []byte("new-zedhub-1.1.0"),
	})
	if err := os.WriteFile(filepath.Join(srcDir, "zedhubd"), []byte("Xew-zedhubd-1.1.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetDir := setupTargetDir(t)
	clk := &testClock{t: time.Now()}
	svc := &fakeService{}
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, svc, &fakeProbe{versions: []string{"1.1.0"}}, clk)

	err := runWithDeps(context.Background(), Options{
		Source:         srcDir,
		TargetDir:      targetDir,
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, auth.policy, d)
	if !errors.Is(err, update.ErrFileMismatch) {
		t.Fatalf("err = %v, want ErrFileMismatch", err)
	}
	assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("old-zedhub-1.0.0"))
	if _, err := os.Stat(filepath.Join(targetDir, "zedhubd.new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged .new file should be cleaned up")
	}
	if svc.restarts != 0 {
		t.Fatalf("restarts = %d, want 0", svc.restarts)
	}
}

// Catches: installing files intended for a different OS/architecture target.
func TestRunWrongTargetLeavesTargetUnchanged(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-arm64", map[string][]byte{
		"zedhubd": []byte("arm64-zedhubd-1.1.0"),
	})
	targetDir := setupTargetDir(t)
	clk := &testClock{t: time.Now()}
	svc := &fakeService{}
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, svc, &fakeProbe{versions: []string{"1.1.0"}}, clk)

	err := runWithDeps(context.Background(), Options{
		Source:         srcDir,
		TargetDir:      targetDir,
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, auth.policy, d)
	if !errors.Is(err, update.ErrTargetNotFound) {
		t.Fatalf("err = %v, want ErrTargetNotFound", err)
	}
	assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
	if svc.restarts != 0 {
		t.Fatalf("restarts = %d, want 0", svc.restarts)
	}
}

// Catches: allowing downgrades or reinstalling the same version (ADR-234).
func TestRunLowerAndEqualVersionRefused(t *testing.T) {
	auth := newSyntheticAuthority(t)
	for _, tc := range []struct {
		name    string
		current string
		next    string
	}{
		{"lower", "1.2.0", "1.1.0"},
		{"equal", "1.2.0", "1.2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srcDir, _, _ := writeReleaseDir(t, auth, tc.next, "linux-amd64", map[string][]byte{
				"zedhubd": []byte("bin"),
			})
			targetDir := setupTargetDir(t)
			clk := &testClock{t: time.Now()}
			svc := &fakeService{}
			d := newTestDeps(newOSFS(), &fakePkgMgr{}, svc, &fakeProbe{versions: []string{tc.next}}, clk)

			err := runWithDeps(context.Background(), Options{
				Source:         srcDir,
				TargetDir:      targetDir,
				CurrentVersion: tc.current,
				Target:         "linux-amd64",
			}, auth.policy, d)
			if !errors.Is(err, update.ErrVersionNotNewer) {
				t.Fatalf("err = %v, want ErrVersionNotNewer", err)
			}
			assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
			if svc.restarts != 0 {
				t.Fatalf("restarts = %d, want 0", svc.restarts)
			}
		})
	}
}

// Catches: updating a deb- or rpm-owned binary instead of refusing and naming the package manager (ADR-133, ADR-234).
func TestRunPackageOwnedRefused(t *testing.T) {
	auth := newSyntheticAuthority(t)
	for _, tc := range []struct {
		owner string
		want  string
	}{
		{"deb", "apt"},
		{"rpm", "dnf"},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			targetDir := setupTargetDir(t)
			clk := &testClock{t: time.Now()}
			d := newTestDeps(newOSFS(), &fakePkgMgr{owner: tc.owner}, &fakeService{}, &fakeProbe{}, clk)
			d.openSource = func(context.Context, string) (releaseSource, error) {
				t.Fatal("source must not be opened for package-owned binary")
				return nil, nil
			}
			err := runWithDeps(context.Background(), Options{
				Source:         t.TempDir(),
				TargetDir:      targetDir,
				CurrentVersion: "1.0.0",
				Target:         "linux-amd64",
			}, auth.policy, d)
			if !errors.Is(err, ErrPackageManaged) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrPackageManaged mentioning %q", err, tc.want)
			}
		})
	}
}

// Catches: running an update without root privileges (AB-20).
func TestRunNotRootRefused(t *testing.T) {
	auth := newSyntheticAuthority(t)
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, &fakeService{}, &fakeProbe{}, &testClock{t: time.Now()})
	d.isRoot = func() bool { return false }

	err := runWithDeps(context.Background(), Options{
		Source:         t.TempDir(),
		TargetDir:      t.TempDir(),
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, auth.policy, d)
	if !errors.Is(err, ErrNotRoot) {
		t.Fatalf("err = %v, want ErrNotRoot", err)
	}
}

// Catches: skipping rollback when systemctl restart fails after swapping binaries.
func TestRunRestartFailureRollsBack(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", map[string][]byte{
		"zedhubd": []byte("new-zedhubd-1.1.0"),
		"zedhub":  []byte("new-zedhub-1.1.0"),
	})
	targetDir := setupTargetDir(t)
	svc := &fakeService{failAt: map[int]error{1: errors.New("restart failed")}}
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, svc, &fakeProbe{versions: []string{"1.1.0"}}, &testClock{t: time.Now()})

	err := runWithDeps(context.Background(), Options{
		Source:         srcDir,
		TargetDir:      targetDir,
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, auth.policy, d)
	if !errors.Is(err, ErrRestartFailed) {
		t.Fatalf("err = %v, want ErrRestartFailed", err)
	}
	assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("old-zedhub-1.0.0"))
	if svc.restarts != 2 {
		t.Fatalf("restarts = %d, want 2 (initial + rollback)", svc.restarts)
	}
}

// Catches: leaving a new binary installed when the socket reports the wrong version after restart.
func TestRunWrongVersionAfterRestartRollsBack(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", map[string][]byte{
		"zedhubd": []byte("new-zedhubd-1.1.0"),
		"zedhub":  []byte("new-zedhub-1.1.0"),
	})
	targetDir := setupTargetDir(t)
	svc := &fakeService{}
	probe := &fakeProbe{versions: []string{"1.0.0"}}
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, svc, probe, &testClock{t: time.Now()})

	err := runWithDeps(context.Background(), Options{
		Source:         srcDir,
		TargetDir:      targetDir,
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
		HealthTimeout:  1 * time.Second,
	}, auth.policy, d)
	if !errors.Is(err, ErrHealthCheck) {
		t.Fatalf("err = %v, want ErrHealthCheck", err)
	}
	assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("old-zedhub-1.0.0"))
	if svc.restarts != 2 {
		t.Fatalf("restarts = %d, want 2 (initial + rollback)", svc.restarts)
	}
}

// Catches: leaving a split or unrecoverable directory after a crash at any of the four crash points.
func TestRunCrashRecoveryAllPoints(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", map[string][]byte{
		"zedhubd": []byte("new-zedhubd-1.1.0"),
		"zedhub":  []byte("new-zedhub-1.1.0"),
	})

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{
			name: "crash-point-1-staging",
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "zedhubd.new"), []byte("partial"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := writeJournal(newOSFS(), dir, journalState{Phase: phaseStaging, Version: "1.1.0", Files: []string{"zedhubd", "zedhub"}}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "crash-point-2-backing-up",
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "zedhubd.new"), []byte("staged"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "zedhubd.previous.tmp"), []byte("old-tmp"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := writeJournal(newOSFS(), dir, journalState{Phase: phaseBackingUp, Version: "1.1.0", Files: []string{"zedhubd", "zedhub"}}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "crash-point-3-swapping-mid-pair",
			setup: func(t *testing.T, dir string) {
				// Simulate zedhubd swapped to new, zedhub still old, both .previous intact.
				if err := os.WriteFile(filepath.Join(dir, "zedhubd.previous"), []byte("old-zedhubd-1.0.0"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "zedhub.previous"), []byte("old-zedhub-1.0.0"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "zedhubd"), []byte("crashed-new-zedhubd"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "zedhub.new"), []byte("crashed-new-zedhub"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := writeJournal(newOSFS(), dir, journalState{Phase: phaseSwapping, Version: "1.1.0", Files: []string{"zedhubd", "zedhub"}}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "crash-point-4-restarting-unconfirmed",
			setup: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "zedhubd.previous"), []byte("old-zedhubd-1.0.0"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "zedhub.previous"), []byte("old-zedhub-1.0.0"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "zedhubd"), []byte("unconfirmed-new-zedhubd"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "zedhub"), []byte("unconfirmed-new-zedhub"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := writeJournal(newOSFS(), dir, journalState{Phase: phaseRestart, Version: "1.1.0", Files: []string{"zedhubd", "zedhub"}}); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targetDir := setupTargetDir(t)
			tc.setup(t, targetDir)

			// After the first rename the service can run either version, so it
			// must restart, and the command must start again.
			swapped := strings.Contains(tc.name, "swapping") || strings.Contains(tc.name, "restarting")
			var want error
			wantRestarts := 0
			if swapped {
				want, wantRestarts = ErrInterrupted, 1
			}
			svc := &fakeService{}
			if err := recoverIfNeeded(context.Background(), deps{fs: newOSFS(), service: svc}, targetDir); !errors.Is(err, want) {
				t.Fatalf("recoverIfNeeded = %v, want %v", err, want)
			}
			if svc.restarts != wantRestarts {
				t.Fatalf("restarts = %d, want %d", svc.restarts, wantRestarts)
			}
			assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
			assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("old-zedhub-1.0.0"))

			// Re-create the crashed state and confirm a full second Run repairs and succeeds.
			tc.setup(t, targetDir)
			d := newTestDeps(newOSFS(), &fakePkgMgr{}, &fakeService{}, &fakeProbe{versions: []string{"1.1.0"}}, &testClock{t: time.Now()})
			opts := Options{Source: srcDir, TargetDir: targetDir, CurrentVersion: "1.0.0", Target: "linux-amd64"}
			err := runWithDeps(context.Background(), opts, auth.policy, d)
			if swapped {
				if !errors.Is(err, ErrInterrupted) {
					t.Fatalf("second run after crash = %v, want ErrInterrupted", err)
				}
				err = runWithDeps(context.Background(), opts, auth.policy, d)
			}
			if err != nil {
				t.Fatalf("run after recovery failed: %v", err)
			}
			assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("new-zedhubd-1.1.0"))
			assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("new-zedhub-1.1.0"))
			if _, err := os.Stat(filepath.Join(targetDir, journalFileName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("journal should be cleared after second run")
			}
		})
	}
}

// Catches: following a symbolic link in the target directory when staging, backing up, or swapping.
func TestRunSymlinkInTargetRefused(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", map[string][]byte{
		"zedhubd": []byte("new-zedhubd-1.1.0"),
		"zedhub":  []byte("new-zedhub-1.1.0"),
	})
	for _, rel := range []string{"zedhubd", "zedhubd.previous", "zedhubd.new", journalFileName} {
		t.Run(rel, func(t *testing.T) {
			targetDir := setupTargetDir(t)
			fs := newOSFS()
			fs.symlinks[filepath.Clean(filepath.Join(targetDir, rel))] = true
			d := newTestDeps(fs, &fakePkgMgr{}, &fakeService{}, &fakeProbe{versions: []string{"1.1.0"}}, &testClock{t: time.Now()})

			err := runWithDeps(context.Background(), Options{
				Source:         srcDir,
				TargetDir:      targetDir,
				CurrentVersion: "1.0.0",
				Target:         "linux-amd64",
			}, auth.policy, d)
			if !errors.Is(err, ErrSymlink) {
				t.Fatalf("err = %v, want ErrSymlink", err)
			}
		})
	}
}

// Catches: parsing an unsigned malformed manifest instead of rejecting its signature first (AB-23).
func TestRunUnsignedManifestNeverParsed(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, manifestFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, bundleFileName), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetDir := setupTargetDir(t)
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, &fakeService{}, &fakeProbe{}, &testClock{t: time.Now()})

	err := runWithDeps(context.Background(), Options{
		Source:         srcDir,
		TargetDir:      targetDir,
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, auth.policy, d)
	if !errors.Is(err, update.ErrInvalidSignature) || errors.Is(err, update.ErrInvalidManifest) {
		t.Fatalf("err = %v, want ErrInvalidSignature without parsing", err)
	}
}

// Catches: running two updates concurrently when the lock file is held.
func TestRunLockBusyRefused(t *testing.T) {
	auth := newSyntheticAuthority(t)
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, &fakeService{}, &fakeProbe{}, &testClock{t: time.Now()})
	d.acquireLock = func(string) (lockHandle, error) { return nil, ErrBusy }

	err := runWithDeps(context.Background(), Options{
		Source:         t.TempDir(),
		TargetDir:      t.TempDir(),
		CurrentVersion: "1.0.0",
		Target:         "linux-amd64",
	}, auth.policy, d)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v, want ErrBusy", err)
	}
}

// Catches: accepting plain http://, cross-origin/downgrade redirects, or leaking URL query tokens in errors.
func TestFetchHTTPAndRedirectRefused(t *testing.T) {
	t.Run("plain-http-refused", func(t *testing.T) {
		_, err := openSource(context.Background(), "http://example.test/releases/", newOSFS(), nil)
		if !errors.Is(err, ErrInsecureSource) {
			t.Fatalf("err = %v, want ErrInsecureSource", err)
		}
	})

	t.Run("userinfo-refused", func(t *testing.T) {
		_, err := openSource(context.Background(), "https://user:SYNTHETIC_SECRET@example.test/releases/", newOSFS(), nil)
		if !errors.Is(err, ErrInvalidSource) || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Fatalf("err = %v, want sanitized ErrInvalidSource", err)
		}
	})

	t.Run("redirect-to-http-and-other-host-refused", func(t *testing.T) {
		srv, pool := newTLS13TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "manifest.json") {
				http.Redirect(w, r, "http://127.0.0.1:1/manifest.json", http.StatusFound)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		src, err := openSource(context.Background(), srv.URL+"/rel/", newOSFS(), &tls.Config{RootCAs: pool})
		if err != nil {
			t.Fatalf("openSource: %v", err)
		}
		defer func() { _ = src.Close() }()
		_, err = src.ReadFile(context.Background(), manifestFileName, update.MaxManifestBytes)
		if !errors.Is(err, ErrRedirectRefused) {
			t.Fatalf("err = %v, want ErrRedirectRefused", err)
		}
	})

	t.Run("query-token-not-in-error", func(t *testing.T) {
		srv, pool := newTLS13TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "nope", http.StatusNotFound)
		}))
		defer srv.Close()

		src, err := openSource(context.Background(), srv.URL+"/rel/?token=SYNTHETIC_QUERY_SECRET", newOSFS(), &tls.Config{RootCAs: pool})
		if err != nil {
			t.Fatalf("openSource: %v", err)
		}
		defer func() { _ = src.Close() }()
		_, err = src.ReadFile(context.Background(), manifestFileName, update.MaxManifestBytes)
		if !errors.Is(err, ErrFetch) || strings.Contains(err.Error(), "SYNTHETIC_QUERY_SECRET") {
			t.Fatalf("err = %v, want ErrFetch without query secret", err)
		}
	})

	t.Run("tls13-loopback-accepted", func(t *testing.T) {
		auth := newSyntheticAuthority(t)
		bin := []byte("https-zedhubd-1.1.0")
		m := update.Manifest{
			SchemaVersion: update.ManifestSchemaVersion,
			Version:       "1.1.0",
			Files: []update.ManifestFile{
				{Component: "zedhubd", Target: "linux-amd64", Name: "zedhubd", Size: int64(len(bin)), SHA256: sha256Hex(bin)},
				{Component: "zedhub", Target: "linux-amd64", Name: "zedhub", Size: int64(len(bin)), SHA256: sha256Hex(bin)},
			},
		}
		manifestBytes, _ := json.Marshal(m)
		bundleBytes := auth.sign(t, manifestBytes)

		srv, pool := newTLS13TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/rel/" + manifestFileName:
				_, _ = w.Write(manifestBytes)
			case "/rel/" + bundleFileName:
				_, _ = w.Write(bundleBytes)
			case "/rel/zedhubd", "/rel/zedhub":
				_, _ = w.Write(bin)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		targetDir := setupTargetDir(t)
		fs := newOSFS()
		d := newTestDeps(fs, &fakePkgMgr{}, &fakeService{}, &fakeProbe{versions: []string{"1.1.0"}}, &testClock{t: time.Now()})
		d.openSource = func(ctx context.Context, source string) (releaseSource, error) {
			return openSource(ctx, source, fs, &tls.Config{RootCAs: pool})
		}

		err := runWithDeps(context.Background(), Options{
			Source:         srv.URL + "/rel/",
			TargetDir:      targetDir,
			CurrentVersion: "1.0.0",
			Target:         "linux-amd64",
		}, auth.policy, d)
		if err != nil {
			t.Fatalf("https update failed: %v", err)
		}
		assertFileContent(t, filepath.Join(targetDir, "zedhubd"), bin)
	})
}

// Catches: non-Linux stub accidentally succeeding or failing with a different error.
func TestRunUnsupportedPlatformStub(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("stub applies to non-Linux platforms only")
	}
	err := Run(context.Background(), Options{Source: "https://example.test/rel/"})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Run err = %v, want ErrUnsupported", err)
	}
}

func newTLS13TestServer(t *testing.T, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
			Leaf:        cert,
		}},
	}
	srv.StartTLS()
	return srv, pool
}

// Ctrl-C while the new version starts must still bring the old one back.
func TestRunCanceledWhileWaitingRollsBack(t *testing.T) {
	auth := newSyntheticAuthority(t)
	srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", map[string][]byte{
		"zedhubd": []byte("new-zedhubd"),
		"zedhub":  []byte("new-zedhub"),
	})
	targetDir := setupTargetDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := &ctxService{}
	d := newTestDeps(newOSFS(), &fakePkgMgr{}, nil, &fakeProbe{versions: []string{"1.0.0"}}, &testClock{t: time.Now()})
	d.service = svc
	d.sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}
	err := runWithDeps(ctx, Options{Source: srcDir, TargetDir: targetDir, CurrentVersion: "1.0.0", Target: "linux-amd64"}, auth.policy, d)
	if !errors.Is(err, ErrHealthCheck) || errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("err = %v, want only ErrHealthCheck", err)
	}
	if svc.done != 2 {
		t.Fatalf("completed restarts = %d, want 2", svc.done)
	}
	assertFileContent(t, filepath.Join(targetDir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
	assertFileContent(t, filepath.Join(targetDir, "zedhub"), []byte("old-zedhub-1.0.0"))
}

// ctxService fails like exec.CommandContext does when its context has ended.
type ctxService struct{ done int }

func (s *ctxService) Restart(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.done++
	return nil
}

// A release for this target can also hold the server programs.
func TestRunInstallsOnlyAgentPrograms(t *testing.T) {
	auth := newSyntheticAuthority(t)
	run := func(t *testing.T, files map[string][]byte) (string, error) {
		srcDir, _, _ := writeReleaseDir(t, auth, "1.1.0", "linux-amd64", files)
		targetDir := setupTargetDir(t)
		d := newTestDeps(newOSFS(), &fakePkgMgr{}, &fakeService{}, &fakeProbe{versions: []string{"1.1.0"}}, &testClock{t: time.Now()})
		return targetDir, runWithDeps(context.Background(), Options{Source: srcDir, TargetDir: targetDir, CurrentVersion: "1.0.0", Target: "linux-amd64"}, auth.policy, d)
	}
	dir, err := run(t, map[string][]byte{"zedhubd": []byte("a"), "zedhub": []byte("b"), "zedhub-controller": []byte("c")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "zedhub-controller")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the controller was installed: %v", err)
	}
	dir, err = run(t, map[string][]byte{"zedhubd": []byte("a")})
	if !errors.Is(err, update.ErrTargetNotFound) {
		t.Fatalf("release without zedhub = %v, want ErrTargetNotFound", err)
	}
	assertFileContent(t, filepath.Join(dir, "zedhubd"), []byte("old-zedhubd-1.0.0"))
}
