package update

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func makeTargetOnlyManifest(t *testing.T, version, target string, payload []byte) []byte {
	t.Helper()
	m := Manifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       version,
		Files: []ManifestFile{
			{
				Component: "zedhubd",
				Target:    target,
				Name:      "zedhubd",
				Size:      int64(len(payload)),
				SHA256:    sha256Hex(payload),
			},
		},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("json.Marshal manifest: %v", err)
	}
	return raw
}

// Catches: accepting a validly signed manifest for an older or equal release (downgrade/replay) (AB-23).
func TestVerifyReleaseRefusesSignedOlderRelease(t *testing.T) {
	auth := newSyntheticAuthority(t, testIssuer, testSubject)
	amd64Bin := []byte("synthetic older linux-amd64 binary")
	arm64Bin := []byte("synthetic older linux-arm64 binary")

	for _, tc := range []struct {
		name    string
		current string
		signed  string
	}{
		{"older-patch", "1.2.1", "1.2.0"},
		{"older-major", "2.0.0", "1.9.9"},
		{"equal-release", "1.2.0", "1.2.0"},
		{"prerelease-after-final", "1.2.0", "1.2.0-rc.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifestBytes, _ := makeTestManifest(tc.signed, amd64Bin, arm64Bin)
			bundleBytes := auth.sign(t, testIssuer, testSubject, manifestBytes)

			manifest, err := VerifyRelease(context.Background(), manifestBytes, bundleBytes, auth.policy)
			if err != nil {
				t.Fatalf("VerifyRelease unexpectedly rejected validly signed manifest %s: %v", tc.signed, err)
			}
			if err := CheckUpgrade(tc.current, manifest.Version); !errors.Is(err, ErrVersionNotNewer) {
				t.Fatalf("CheckUpgrade(%q, %q) err = %v, want ErrVersionNotNewer", tc.current, manifest.Version, err)
			}
		})
	}
}

// Catches: selecting or falling back to files belonging to another platform/target in a signed manifest (AB-23).
func TestVerifyReleaseRefusesManifestOfAnotherTarget(t *testing.T) {
	auth := newSyntheticAuthority(t, testIssuer, testSubject)
	otherBin := []byte("synthetic darwin-arm64 binary")
	manifestBytes := makeTargetOnlyManifest(t, "1.3.0", "darwin-arm64", otherBin)
	bundleBytes := auth.sign(t, testIssuer, testSubject, manifestBytes)

	manifest, err := VerifyRelease(context.Background(), manifestBytes, bundleBytes, auth.policy)
	if err != nil {
		t.Fatalf("VerifyRelease unexpectedly rejected validly signed manifest: %v", err)
	}
	if _, err := manifest.Select("linux-amd64"); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("Select(linux-amd64) on darwin-arm64-only manifest err = %v, want ErrTargetNotFound", err)
	}
	if _, err := manifest.Select("windows-amd64"); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("Select(windows-amd64) on darwin-arm64-only manifest err = %v, want ErrTargetNotFound", err)
	}
}

// Catches: accepting a valid Sigstore bundle from another manifest with the same version and target
// when only the artifact digest differs (AB-23).
func TestVerifyReleaseRefusesBundleOfSameVersionDifferentDigest(t *testing.T) {
	auth := newSyntheticAuthority(t, testIssuer, testSubject)
	goodBin := []byte("synthetic legitimate zedhubd binary")
	evilBin := []byte("synthetic substituted zedhubd binary")

	manifestA, _ := makeTestManifest("1.3.0", goodBin, goodBin)
	manifestB, _ := makeTestManifest("1.3.0", evilBin, evilBin)
	bundleA := auth.sign(t, testIssuer, testSubject, manifestA)

	if _, err := VerifyRelease(context.Background(), manifestB, bundleA, auth.policy); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyRelease(manifestB, bundleA) err = %v, want ErrInvalidSignature", err)
	}
}
