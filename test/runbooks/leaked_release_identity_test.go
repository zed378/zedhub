package runbooks_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/zed378/zedhub/internal/update"
	"google.golang.org/protobuf/encoding/protojson"
)

// TestAB23_LeakedReleaseIdentityRunbookExercise follows the compromised release
// signer identity playbook (docs/DEVOPS/03-RUNBOOKS.md and
// docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md, ADR-028):
// move the verifier policy to a replacement exact issuer/subject identity and
// prove that a release signed by the withdrawn identity is refused while a
// release signed by the replacement identity is accepted.
//
// Production change caught: relaxing exact issuer/subject pinning in
// internal/release or internal/update so a withdrawn release identity still
// passes verification under the replacement policy.
func TestAB23_LeakedReleaseIdentityRunbookExercise(t *testing.T) {
	const (
		issuer       = "https://oidc.example.test"
		oldSubject   = "release-old@example.test"
		newSubject   = "release-new@example.test"
		releaseAsset = "synthetic zedhubd release binary"
	)

	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatalf("NewVirtualSigstore: %v", err)
	}
	trustedRootJSON := marshalSyntheticTrustedRoot(t, vs)

	sum := sha256.Sum256([]byte(releaseAsset))
	manifest := update.Manifest{
		SchemaVersion: update.ManifestSchemaVersion,
		Version:       "1.2.3",
		Files: []update.ManifestFile{
			{
				Component: "zedhubd",
				Target:    "linux-amd64",
				Name:      "zedhubd",
				Size:      int64(len(releaseAsset)),
				SHA256:    hex.EncodeToString(sum[:]),
			},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	oldBundle := signSyntheticManifest(t, vs, issuer, oldSubject, manifestBytes)
	newBundle := signSyntheticManifest(t, vs, issuer, newSubject, manifestBytes)

	newPolicy := update.Policy{
		Issuer:          issuer,
		Subject:         newSubject,
		TrustedRootJSON: trustedRootJSON,
	}

	if _, err := update.VerifyRelease(context.Background(), manifestBytes, oldBundle, newPolicy); !errors.Is(err, update.ErrInvalidSignature) {
		t.Fatalf("AB-23: release signed by withdrawn identity was accepted or returned wrong error: %v", err)
	}

	verified, err := update.VerifyRelease(context.Background(), manifestBytes, newBundle, newPolicy)
	if err != nil {
		t.Fatalf("release signed by replacement identity was refused: %v", err)
	}
	if verified.Version != manifest.Version {
		t.Fatalf("verified.Version = %q, want %q", verified.Version, manifest.Version)
	}
}

func marshalSyntheticTrustedRoot(t *testing.T, vs *ca.VirtualSigstore) []byte {
	t.Helper()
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
	tr, err := root.NewTrustedRoot(
		root.TrustedRootMediaType01,
		vs.FulcioCertificateAuthorities(),
		nil,
		vs.TimestampingAuthorities(),
		rekorLogs,
	)
	if err != nil {
		t.Fatalf("NewTrustedRoot: %v", err)
	}
	out, err := tr.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	return out
}

func signSyntheticManifest(t *testing.T, vs *ca.VirtualSigstore, issuer, subject string, manifest []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(manifest)
	statement := fmt.Appendf(nil,
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"manifest.json","digest":{"sha256":"%s"}}],"predicateType":"https://zedhub.invalid/test-provenance/v1","predicate":{}}`,
		hex.EncodeToString(sum[:]),
	)
	entity, err := vs.AttestHashedRekordV2(subject, issuer, statement)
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
