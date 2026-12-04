package abuse

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/cafile"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

// U139: use only generated synthetic identities; never print rejected bytes
// or dependency errors while testing hard rules 1 and 12 (AB-21).
const bootstrapBinding = `{"version":1,"controller_id":"bootstrap-test","network_id":"11111111-1111-4111-8111-111111111111","node_id":"22222222-2222-4222-8222-222222222222","client_op_id":"AQ=="}`

func TestAB21_BootstrapIdentityRejectsCredentialSmuggling(t *testing.T) {
	const canary = "synthetic-bootstrap-credential"
	for name, raw := range map[string]string{
		"credential-field":  strings.Replace(bootstrapBinding, `"version":1`, `"version":1,"preauth_key":"`+canary+`"`, 1),
		"escaped-duplicate": strings.Replace(bootstrapBinding, `"controller_id":"bootstrap-test"`, `"controller_id":"bootstrap-test","\u0063ontroller_id":"`+canary+`"`, 1),
		"trailing-secret":   bootstrapBinding + `{"preauth_key":"` + canary + `"}`,
		"oversized":         bootstrapBinding + strings.Repeat(" ", 4097),
	} {
		t.Run(name, func(t *testing.T) {
			record, err := identity.Parse([]byte(raw))
			if record != nil || !errors.Is(err, identity.ErrInvalid) {
				t.Fatal("ADR-101 rejected input returned identity authority")
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatal("identity diagnostic disclosed rejected input")
			}
		})
	}
}

func TestAB20_BootstrapIdentityCannotSwitchBinding(t *testing.T) {
	if !bootstrapLinuxRoot(t) {
		return
	}
	store, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal("open isolated identity store")
	}
	original, err := identity.Parse([]byte(bootstrapBinding))
	if err != nil {
		t.Fatal("parse synthetic binding")
	}
	ctx := context.Background()
	if err := store.Save(ctx, *original); err != nil {
		t.Fatal("persist synthetic binding")
	}
	for _, field := range []string{"controller", "network", "node", "operation"} {
		t.Run(field, func(t *testing.T) {
			changed := *original
			switch field {
			case "controller":
				changed.ControllerID = "other-controller"
			case "network":
				changed.NetworkID = "33333333-3333-4333-8333-333333333333"
			case "node":
				changed.NodeID = "44444444-4444-4444-8444-444444444444"
			case "operation":
				changed.ClientOpID = []byte{2}
			}
			if !errors.Is(store.Save(ctx, changed), identity.ErrMismatch) {
				t.Fatal("ADR-101 allowed a different identity to replace the binding")
			}
			got, err := store.Load(ctx, "bootstrap-test")
			if err != nil || got == nil || got.ControllerID != "bootstrap-test" || got.NetworkID != "11111111-1111-4111-8111-111111111111" || got.NodeID != "22222222-2222-4222-8222-222222222222" || !bytes.Equal(got.ClientOpID, []byte{1}) {
				t.Fatal("rejected replacement changed durable identity")
			}
		})
	}
	if got, err := store.Load(ctx, "other-controller"); got != nil || !errors.Is(err, identity.ErrMismatch) {
		t.Fatal("stored binding authorized a different controller")
	}
}

func bootstrapLinuxRoot(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		if _, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "state")); err == nil {
			t.Fatal("protected bootstrap store accepted an unsupported or unprivileged host")
		}
		return false
	}
	return true
}

func TestAB20_AB21_BootstrapCARejectsMixedBundle(t *testing.T) {
	if !bootstrapLinuxRoot(t) {
		return
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic CA")
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Unix(100, 0), NotAfter: time.Unix(200, 0)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal("create synthetic CA certificate")
	}
	valid := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, valid, 0o600); err != nil {
		t.Fatal("write isolated CA file")
	}
	pool, err := cafile.Load(path)
	if err != nil || pool == nil {
		t.Fatal("valid protected bundle rejected")
	}
	want := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("parse generated certificate")
	}
	want.AddCert(parsed)
	if !pool.Equal(want) {
		t.Fatal("explicit CA bundle was widened or ignored")
	}
	const canary = "synthetic-bootstrap-not-a-private-key"
	for name, extra := range map[string][]byte{
		"private-block": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte(canary)}),
		"plain-text":    []byte(canary),
		"broken-block":  []byte("-----BEGIN CERTIFICATE-----\n" + canary + "\n-----END CERTIFICATE-----\n"),
	} {
		t.Run(name, func(t *testing.T) {
			data := append(append([]byte(nil), valid...), extra...)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal("write mixed bundle")
			}
			pool, err := cafile.Load(path)
			if pool != nil || !errors.Is(err, cafile.ErrInvalidBundle) {
				t.Fatal("ADR-102 accepted non-CA content or returned partial trust")
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatal("CA diagnostic disclosed rejected content")
			}
		})
	}
	if err := os.WriteFile(path, valid, 0o600); err != nil {
		t.Fatal("restore valid CA bundle")
	}
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal("set unsafe CA permissions")
	}
	if pool, err := cafile.Load(path); pool != nil || !errors.Is(err, cafile.ErrUnsafeFile) {
		t.Fatal("group-writable CA enabled trust")
	}
}

func TestAB21_BootstrapHandoffRedactsContainingValues(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal("generate synthetic node identity")
	}
	key, err := id.WireGuardPrivateKey()
	if err != nil {
		t.Fatal("handoff synthetic node key")
	}
	// AB-21: containers must preserve the holder's redaction methods, rather
	// than expose its representation through a serialization fallback.
	for _, value := range []any{key, &key, struct{ Key any }{key}, map[string]any{"key": key}} {
		data, err := json.Marshal(value)
		if err != nil || !bytes.Contains(data, []byte("[REDACTED]")) {
			t.Fatal("handoff JSON lost redaction")
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%x"} {
			if !strings.Contains(fmt.Sprintf(verb, value), "[REDACTED]") {
				t.Fatal("handoff formatting lost redaction")
			}
		}
		var output bytes.Buffer
		slog.New(slog.NewJSONHandler(&output, nil)).Info("synthetic bootstrap", "holder", value)
		if !bytes.Contains(output.Bytes(), []byte("[REDACTED]")) {
			t.Fatal("structured handoff logging lost redaction")
		}
	}
	var absent *keys.Identity
	if _, err := absent.WireGuardPrivateKey(); err == nil {
		t.Fatal("missing identity produced a usable handoff")
	}
}

type bootstrapFailingRuntime struct{ credentialReceived bool }

func (r *bootstrapFailingRuntime) Up(_ context.Context, _, _ string, credential string) error {
	r.credentialReceived = credential == "synthetic-bootstrap-transient-credential"
	return errors.New("synthetic-bootstrap-transient-credential")
}

func (*bootstrapFailingRuntime) Down(context.Context) error { return nil }

func TestAB21_BootstrapFailedEnrollmentErasesCredentialBuffer(t *testing.T) {
	// P1-11 section 9 requires clearing the pre-auth buffer after use, including
	// failure paths. Removing erasure must fail without printing the credential.
	r := &bootstrapFailingRuntime{}
	h, err := lifecycle.New(lifecycle.Dependencies{Runtime: r})
	if err != nil {
		t.Fatal("construct lifecycle handler")
	}
	raw := []byte(`{"preauth_key":"synthetic-bootstrap-transient-credential"}`)
	req, err := localapi.DecodeRequest(append(append([]byte(`{"version":1,"method":"up","payload":`), raw...), '}'))
	if err != nil {
		t.Fatal("decode valid synthetic enrollment request")
	}
	resp, err := h.Handle(context.Background(), req)
	if err != nil || resp.OK || !r.credentialReceived {
		t.Fatal("failed enrollment did not exercise credential handoff")
	}
	encoded, err := localapi.EncodeResponse(resp)
	if err != nil || bytes.Contains(encoded, []byte("synthetic-bootstrap-transient-credential")) {
		t.Fatal("failed enrollment response disclosed credential")
	}
	if bytes.Contains(req.Payload, []byte("synthetic-bootstrap-transient-credential")) {
		t.Fatal("failed enrollment retained pre-auth credential in request payload after use (P1-11 section 9)")
	}
}
