package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	testIssuer  = "https://oidc.example.test"
	testSubject = "release-signer@example.test"
)

type syntheticAuthority struct {
	vs              *ca.VirtualSigstore
	trustedRootJSON []byte
	policy          Policy
}

func newSyntheticAuthority(t *testing.T, issuer, subject string) *syntheticAuthority {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore: %v", err)
	}
	rootJSON := marshalTrustedRoot(t, vs, time.Time{})
	return &syntheticAuthority{
		vs:              vs,
		trustedRootJSON: rootJSON,
		policy: Policy{
			Issuer:          issuer,
			Subject:         subject,
			TrustedRootJSON: rootJSON,
		},
	}
}

func marshalTrustedRoot(t *testing.T, vs *ca.VirtualSigstore, forceEnd time.Time) []byte {
	t.Helper()
	rekorLogs := vs.RekorLogs()
	for logIDHex, logEntry := range rekorLogs {
		rawID, err := hex.DecodeString(logIDHex)
		if err != nil {
			t.Fatalf("decode virtual rekor log id: %v", err)
		}
		copied := *logEntry
		copied.ID = rawID
		if !forceEnd.IsZero() {
			copied.ValidityPeriodStart = forceEnd.Add(-24 * time.Hour)
			copied.ValidityPeriodEnd = forceEnd
		}
		rekorLogs[logIDHex] = &copied
	}
	cas := vs.FulcioCertificateAuthorities()
	if !forceEnd.IsZero() {
		expired := make([]root.CertificateAuthority, 0, len(cas))
		for _, entry := range cas {
			fulcio, ok := entry.(*root.FulcioCertificateAuthority)
			if !ok {
				expired = append(expired, entry)
				continue
			}
			copied := *fulcio
			copied.ValidityPeriodStart = forceEnd.Add(-24 * time.Hour)
			copied.ValidityPeriodEnd = forceEnd
			expired = append(expired, &copied)
		}
		cas = expired
	}
	trustedRoot, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		cas,
		nil,
		vs.TimestampingAuthorities(),
		rekorLogs,
	)
	if err != nil {
		t.Fatalf("NewTrustedRoot: %v", err)
	}
	out, err := trustedRoot.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON trusted root: %v", err)
	}
	return out
}

func (a *syntheticAuthority) sign(t *testing.T, issuer, subject string, artifact []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(artifact)
	statement := fmt.Appendf(nil,
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"manifest.json","digest":{"sha256":"%s"}}],"predicateType":"https://zedhub.invalid/test-provenance/v1","predicate":{}}`,
		hex.EncodeToString(sum[:]),
	)
	entity, err := a.vs.AttestHashedRekordV2(subject, issuer, statement)
	if err != nil {
		t.Fatalf("AttestHashedRekordV2: %v", err)
	}
	return marshalVirtualBundle(t, entity)
}

func marshalVirtualBundle(t *testing.T, entity *ca.TestEntity) []byte {
	t.Helper()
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
		t.Fatalf("decode DSSE payload: %v", err)
	}
	sigs := make([]*protodsse.Signature, 0, len(rawEnv.Signatures))
	for _, s := range rawEnv.Signatures {
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			t.Fatalf("decode DSSE signature: %v", err)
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
		t.Fatalf("protojson.Marshal virtual bundle: %v", err)
	}
	return out
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func makeTestManifest(version string, amd64Data, arm64Data []byte) ([]byte, Manifest) {
	m := Manifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       version,
		Files: []ManifestFile{
			{
				Component: "zedhubd",
				Target:    "linux-amd64",
				Name:      "zedhubd",
				Size:      int64(len(amd64Data)),
				SHA256:    sha256Hex(amd64Data),
			},
			{
				Component: "zedhubd",
				Target:    "linux-arm64",
				Name:      "zedhubd",
				Size:      int64(len(arm64Data)),
				SHA256:    sha256Hex(arm64Data),
			},
		},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return raw, m
}

// Catches: DefaultPolicy shipping a non-empty signer or allowing verification without SG-09.
func TestDefaultPolicyRefusesEverything(t *testing.T) {
	policy := DefaultPolicy()
	if policy.Subject != "" {
		t.Fatalf("DefaultPolicy().Subject = %q, want empty until SG-09", policy.Subject)
	}
	raw, _ := makeTestManifest("1.2.0", []byte("amd64"), []byte("arm64"))
	_, err := VerifyRelease(context.Background(), raw, []byte("{}"), policy)
	if !errors.Is(err, ErrNoReleaseIdentity) {
		t.Fatalf("VerifyRelease(DefaultPolicy) err = %v, want ErrNoReleaseIdentity", err)
	}
}

// Catches: regressions in the full accepted path (verify -> upgrade check -> select -> stream copy).
func TestVerifyReleaseAccepted(t *testing.T) {
	auth := newSyntheticAuthority(t, testIssuer, testSubject)
	amd64Bin := []byte("synthetic linux-amd64 zedhubd binary")
	arm64Bin := []byte("synthetic linux-arm64 zedhubd binary")
	manifestBytes, _ := makeTestManifest("1.2.0", amd64Bin, arm64Bin)
	bundleBytes := auth.sign(t, testIssuer, testSubject, manifestBytes)

	manifest, err := VerifyRelease(context.Background(), manifestBytes, bundleBytes, auth.policy)
	if err != nil {
		t.Fatalf("VerifyRelease accepted release failed: %v", err)
	}
	if manifest.Version != "1.2.0" {
		t.Fatalf("manifest.Version = %q, want 1.2.0", manifest.Version)
	}
	if err := CheckUpgrade("1.1.0", manifest.Version); err != nil {
		t.Fatalf("CheckUpgrade(1.1.0, 1.2.0) failed: %v", err)
	}
	selected, err := manifest.Select("linux-amd64")
	if err != nil {
		t.Fatalf("Select(linux-amd64) failed: %v", err)
	}
	if len(selected) != 1 || selected[0].Name != "zedhubd" {
		t.Fatalf("Select(linux-amd64) = %+v, want one zedhubd entry", selected)
	}
	var dst bytes.Buffer
	if err := VerifyFile(selected[0], bytes.NewReader(amd64Bin), &dst); err != nil {
		t.Fatalf("VerifyFile valid file failed: %v", err)
	}
	if !bytes.Equal(dst.Bytes(), amd64Bin) {
		t.Fatalf("VerifyFile output mismatch")
	}
}

// Catches: parsing manifest JSON before verifying the Sigstore bundle (AB-23).
func TestVerifyReleaseUnsignedManifestIsNeverParsed(t *testing.T) {
	auth := newSyntheticAuthority(t, testIssuer, testSubject)
	badJSON := []byte("{not valid json")
	_, err := VerifyRelease(context.Background(), badJSON, nil, auth.policy)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("unsigned malformed manifest err = %v, want ErrInvalidSignature", err)
	}
	if errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("unsigned malformed manifest was parsed before signature check")
	}

	otherBundle := auth.sign(t, testIssuer, testSubject, []byte("different bytes"))
	_, err = VerifyRelease(context.Background(), badJSON, otherBundle, auth.policy)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong-bundle malformed manifest err = %v, want ErrInvalidSignature", err)
	}
	if errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("manifest with invalid bundle was parsed before signature check")
	}
}

// Catches: missing bundle, bundle for other bytes, 1-byte manifest tamper, wrong signer,
// wrong issuer, unknown root, and expired root being accepted (AB-23).
func TestVerifyReleaseRejectsBadBundlesAndRoots(t *testing.T) {
	auth := newSyntheticAuthority(t, testIssuer, testSubject)
	otherAuth := newSyntheticAuthority(t, testIssuer, testSubject)

	amd64Bin := []byte("synthetic linux-amd64 binary")
	arm64Bin := []byte("synthetic linux-arm64 binary")
	manifestBytes, _ := makeTestManifest("1.2.0", amd64Bin, arm64Bin)
	bundleBytes := auth.sign(t, testIssuer, testSubject, manifestBytes)

	t.Run("missing-bundle", func(t *testing.T) {
		if _, err := VerifyRelease(context.Background(), manifestBytes, nil, auth.policy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
		if _, err := VerifyRelease(context.Background(), manifestBytes, []byte{}, auth.policy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("bundle-of-other-bytes", func(t *testing.T) {
		otherManifest, _ := makeTestManifest("1.3.0", amd64Bin, arm64Bin)
		otherBundle := auth.sign(t, testIssuer, testSubject, otherManifest)
		if _, err := VerifyRelease(context.Background(), manifestBytes, otherBundle, auth.policy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("one-changed-byte-in-manifest", func(t *testing.T) {
		tampered := append([]byte(nil), manifestBytes...)
		idx := bytes.IndexByte(tampered, '2')
		if idx < 0 {
			t.Fatal("could not find version digit to mutate")
		}
		tampered[idx] = '3'
		if _, err := VerifyRelease(context.Background(), tampered, bundleBytes, auth.policy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("another-signer", func(t *testing.T) {
		otherBundle := auth.sign(t, testIssuer, "attacker@example.test", manifestBytes)
		if _, err := VerifyRelease(context.Background(), manifestBytes, otherBundle, auth.policy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("another-issuer", func(t *testing.T) {
		otherBundle := auth.sign(t, "https://evil-issuer.example.test", testSubject, manifestBytes)
		if _, err := VerifyRelease(context.Background(), manifestBytes, otherBundle, auth.policy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("unknown-root", func(t *testing.T) {
		unknownPolicy := Policy{
			Issuer:          testIssuer,
			Subject:         testSubject,
			TrustedRootJSON: otherAuth.trustedRootJSON,
		}
		if _, err := VerifyRelease(context.Background(), manifestBytes, bundleBytes, unknownPolicy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("expired-root", func(t *testing.T) {
		expiredRoot := marshalTrustedRoot(t, auth.vs, time.Now().Add(-24*time.Hour))
		expiredPolicy := Policy{
			Issuer:          testIssuer,
			Subject:         testSubject,
			TrustedRootJSON: expiredRoot,
		}
		if _, err := VerifyRelease(context.Background(), manifestBytes, bundleBytes, expiredPolicy); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})
}

// Catches: accepting a 1-byte tamper, shorter file, or longer file during streaming copy.
func TestVerifyFile(t *testing.T) {
	data := []byte("synthetic release binary payload")
	entry := ManifestFile{
		Component: "zedhubd",
		Target:    "linux-amd64",
		Name:      "zedhubd",
		Size:      int64(len(data)),
		SHA256:    sha256Hex(data),
	}

	t.Run("valid", func(t *testing.T) {
		var dst bytes.Buffer
		if err := VerifyFile(entry, bytes.NewReader(data), &dst); err != nil {
			t.Fatalf("VerifyFile valid failed: %v", err)
		}
		if !bytes.Equal(dst.Bytes(), data) {
			t.Fatal("VerifyFile wrote wrong bytes")
		}
	})

	t.Run("one-changed-byte", func(t *testing.T) {
		tampered := append([]byte(nil), data...)
		tampered[len(tampered)/2] ^= 1
		var dst bytes.Buffer
		if err := VerifyFile(entry, bytes.NewReader(tampered), &dst); !errors.Is(err, ErrFileMismatch) {
			t.Fatalf("err = %v, want ErrFileMismatch", err)
		}
	})

	t.Run("shorter-file", func(t *testing.T) {
		var dst bytes.Buffer
		if err := VerifyFile(entry, bytes.NewReader(data[:len(data)-1]), &dst); !errors.Is(err, ErrFileMismatch) {
			t.Fatalf("err = %v, want ErrFileMismatch", err)
		}
	})

	t.Run("longer-file", func(t *testing.T) {
		longer := append(append([]byte(nil), data...), '!')
		var dst bytes.Buffer
		err := VerifyFile(entry, bytes.NewReader(longer), &dst)
		if !errors.Is(err, ErrFileMismatch) || !errors.Is(err, ErrFileTooLarge) {
			t.Fatalf("err = %v, want ErrFileMismatch and ErrFileTooLarge", err)
		}
	})
}

// Catches: returning files belonging to another target or mutating manifest state via Select.
func TestSelectTarget(t *testing.T) {
	_, m := makeTestManifest("1.2.0", []byte("amd64"), []byte("arm64"))

	got, err := m.Select("linux-amd64")
	if err != nil {
		t.Fatalf("Select(linux-amd64) failed: %v", err)
	}
	if len(got) != 1 || got[0].Target != "linux-amd64" {
		t.Fatalf("Select(linux-amd64) = %+v", got)
	}
	got[0].Name = "mutated"
	if m.Files[0].Name != "zedhubd" {
		t.Fatal("Select returned a slice aliasing manifest entries")
	}

	if _, err := m.Select("linux-armv7"); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("Select(linux-armv7) err = %v, want ErrTargetNotFound", err)
	}
	if _, err := m.Select("../linux-amd64"); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("Select invalid target err = %v, want ErrTargetNotFound", err)
	}
}

// Catches: accepting lower, equal, or development versions, or inverting prerelease order.
func TestCheckUpgradeAndVersionComparison(t *testing.T) {
	if err := CheckUpgrade("1.0.0", "1.0.1"); err != nil {
		t.Fatalf("1.0.0 -> 1.0.1 failed: %v", err)
	}
	if err := CheckUpgrade("1.2.3-rc.1", "1.2.3"); err != nil {
		t.Fatalf("1.2.3-rc.1 -> 1.2.3 failed: %v", err)
	}
	if err := CheckUpgrade("1.2.3-alpha.1", "1.2.3-beta.1"); err != nil {
		t.Fatalf("1.2.3-alpha.1 -> 1.2.3-beta.1 failed: %v", err)
	}

	for _, tc := range []struct {
		name    string
		current string
		next    string
		wantErr error
	}{
		{"lower-patch", "1.2.1", "1.2.0", ErrVersionNotNewer},
		{"lower-major", "2.0.0", "1.9.9", ErrVersionNotNewer},
		{"equal", "1.2.3", "1.2.3", ErrVersionNotNewer},
		{"final-to-prerelease", "1.2.3", "1.2.3-rc.1", ErrVersionNotNewer},
		{"dev-source", "dev", "1.0.0", ErrDevVersion},
		{"dev-prefix-source", "0.0.0~dev.abc1234", "1.0.0", ErrDevVersion},
		{"dev-candidate", "1.0.0", "dev", ErrDevVersion},
		{"dev-prefix-candidate", "1.0.0", "0.0.0~dev.abc1234", ErrDevVersion},
		{"leading-v-source", "v1.0.0", "1.1.0", ErrInvalidVersion},
		{"leading-v-candidate", "1.0.0", "v1.1.0", ErrInvalidVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckUpgrade(tc.current, tc.next)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CheckUpgrade(%q, %q) err = %v, want %v", tc.current, tc.next, err, tc.wantErr)
			}
		})
	}
}

// Catches: relaxed JSON parsing, duplicate/case-folded keys, path traversal names,
// bad digests/sizes, duplicate component+target pairs, or missing size bounds (AB-04).
func TestParseManifestStrictness(t *testing.T) {
	validDigest := sha256Hex([]byte("ok"))
	valid := fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"%s"}]}`, validDigest)

	if _, err := ParseManifest([]byte(valid)); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	cases := []struct {
		name    string
		data    []byte
		wantErr error
	}{
		{"empty", nil, ErrInvalidManifest},
		{"oversized", bytes.Repeat([]byte(" "), MaxManifestBytes+1), ErrManifestTooLarge},
		{"array-root", []byte("[]"), ErrInvalidManifest},
		{"unknown-field", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","extra":true,"files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"duplicate-key", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.1.0","version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"case-folded-duplicate-key", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","VERSION":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"bad-schema-version", []byte(fmt.Sprintf(`{"schemaVersion":2,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"empty-files", []byte(`{"schemaVersion":1,"version":"1.2.0","files":[]}`), ErrInvalidManifest},
		{"path-slash-in-name", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"bin/zedhubd","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"path-backslash-in-name", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"bin\\zedhubd","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"dotdot-name", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"..","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"uppercase-digest", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"%s"}]}`, strings.ToUpper(validDigest))), ErrInvalidManifest},
		{"short-digest", []byte(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"abcd"}]}`), ErrInvalidManifest},
		{"zero-size", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":0,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
		{"oversize-file", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":%d,"sha256":"%s"}]}`, MaxFileBytes+1, validDigest)), ErrInvalidManifest},
		{"duplicate-component-target", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"a","size":2,"sha256":"%s"},{"component":"zedhubd","target":"linux-amd64","name":"b","size":2,"sha256":"%s"}]}`, validDigest, validDigest)), ErrInvalidManifest},
		{"duplicate-name-per-target", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"1.2.0","files":[{"component":"zedhubd","target":"linux-amd64","name":"same","size":2,"sha256":"%s"},{"component":"zedhub","target":"linux-amd64","name":"same","size":2,"sha256":"%s"}]}`, validDigest, validDigest)), ErrInvalidManifest},
		{"dev-version-in-manifest", []byte(fmt.Sprintf(`{"schemaVersion":1,"version":"0.0.0~dev.abc123","files":[{"component":"zedhubd","target":"linux-amd64","name":"zedhubd","size":2,"sha256":"%s"}]}`, validDigest)), ErrInvalidManifest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest(tc.data)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
