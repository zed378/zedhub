package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/preauthkey"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type syncEventTextBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncEventTextBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncEventTextBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// AB-21: zedhub-controller serve wiring must emit fixed-category operational
// events for startup, history epoch, listener, enrollment challenge outcomes,
// and shutdown without leaking credentials, private keys, IDs, or addresses.
func TestAB21_ControllerServeEventsWired(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "controller.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = repo.Close() }()

	pepRaw := random32(t)
	pep := pepper.FromBytes(pepRaw)
	now := time.Now().UTC()
	nowUnix := now.Unix()

	netID := newID(t)
	ula, err := ipam.GenerateULA48(nil)
	if err != nil {
		t.Fatalf("GenerateULA48: %v", err)
	}
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab21-serve-events",
		IPv4Prefix:       "100.64.210.0/24",
		IPv6ULAPrefix:    ula,
		RequireApproval:  false,
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit:            auditFor(store.AuditActionNetworkCreate, "network", &netID, nowUnix),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	validPAK, err := preauthkey.Generate()
	if err != nil {
		t.Fatalf("preauthkey.Generate: %v", err)
	}
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepRaw, []byte(validPAK.WireValue()))
	if err != nil {
		t.Fatalf("NewPreAuthVerifierMaterial: %v", err)
	}
	credID := newID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        false,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "host command: test",
		Audit:           auditFor("preauth_key.create", "preauth_credential", &credID, nowUnix),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	wrongPAK, err := preauthkey.Generate()
	if err != nil {
		t.Fatalf("preauthkey.Generate wrong: %v", err)
	}

	pki := newSyntheticPKI(t, "controller.test")
	certPath := filepath.Join(t.TempDir(), "synthetic-cert.pem")
	keyPath := filepath.Join(t.TempDir(), "synthetic-key.pem")
	keyDER, err := x509.MarshalPKCS8PrivateKey(pki.serverCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.serverCert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reservedAddr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	var stdout syncEventTextBuffer
	var stderr bytes.Buffer

	serveCtx, stopServe := context.WithCancel(ctx)
	var serveCode int
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		serveCode = admin.RunWithOptions(serveCtx, []string{
			"serve", "--db", dbPath, "--pepper-file", "synthetic-pepper-path",
			"--tls-cert", certPath, "--tls-key", keyPath,
			"--controller-id", "controller.test", "--listen", reservedAddr,
			"--source-attribution", "direct-tcp",
		}, &stdout, &stderr, "test", admin.Options{HostGuard: eventServeHostGuard{
			HostGuard: admin.NewHostGuardForTesting(func() int { return 0 }), secret: pep,
		}})
	}()
	defer func() {
		stopServe()
		<-doneCh
	}()

	// The ready line no longer prints the address (log hygiene), so wait for the
	// fixed text and use the address reserved above.
	listenAddr := ""
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stdout.String(), "listening on configured address") {
			listenAddr = reservedAddr
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if listenAddr == "" {
		t.Fatalf("serve did not report ready; stdout=%q", stdout.String())
	}
	_, listenPort, splitErr := net.SplitHostPort(listenAddr)
	if splitErr != nil {
		t.Fatalf("SplitHostPort(%q): %v", listenAddr, splitErr)
	}

	client := dialControlRawConn(t, listenAddr, pki)

	// 1. Trigger a challenge_rejected event via ADR-040 per-machine ledger exhaustion.
	capID, err := keys.Generate()
	if err != nil {
		t.Fatalf("keys.Generate capID: %v", err)
	}
	capAuth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     capID,
		PreAuthKey:   wrongPAK,
		ControllerID: "controller.test",
		NetworkID:    netID.String(),
		ClientOpID:   []byte("synthetic-canary-cap-op"),
	})
	if err != nil {
		t.Fatalf("NewEnrollAuthenticator cap: %v", err)
	}
	for i := range challenge.MaxPerMachine {
		st, _, _, chalErr := u135EnrollChallenge(ctx, client, capAuth)
		if chalErr != nil {
			t.Fatalf("challenge %d within cap: %v", i+1, chalErr)
		}
		defer func() { _ = st.CloseSend() }()
	}
	if _, _, _, chalErr := u135EnrollChallenge(ctx, client, capAuth); status.Code(chalErr) != codes.ResourceExhausted {
		t.Fatalf("over-cap challenge code = %s (%v), want ResourceExhausted", status.Code(chalErr), chalErr)
	}

	// 2. Trigger an auth_rejected event via wrong pre-auth key during ENROLL.
	badID, err := keys.Generate()
	if err != nil {
		t.Fatalf("keys.Generate badID: %v", err)
	}
	const canaryClientOp = "synthetic-canary-client-op-id"
	badAuth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     badID,
		PreAuthKey:   wrongPAK,
		ControllerID: "controller.test",
		NetworkID:    netID.String(),
		ClientOpID:   []byte(canaryClientOp),
	})
	if err != nil {
		t.Fatalf("NewEnrollAuthenticator bad: %v", err)
	}
	stBad, chBad, verBad, err := u135EnrollChallenge(ctx, client, badAuth)
	if err != nil {
		t.Fatalf("u135EnrollChallenge bad: %v", err)
	}
	proofBad, err := badAuth.SignChallenge(ctx, verBad, chBad)
	if err != nil {
		t.Fatalf("SignChallenge bad: %v", err)
	}
	if err := stBad.Send(proofBad); err != nil {
		t.Fatalf("send bad enroll: %v", err)
	}
	if _, recvErr := stBad.Recv(); status.Code(recvErr) != codes.Unauthenticated {
		t.Fatalf("bad enroll code = %s (%v), want Unauthenticated", status.Code(recvErr), recvErr)
	}

	// 3. Complete a valid ENROLL through the observed challenge handler without leaking secrets.
	goodID, err := keys.Generate()
	if err != nil {
		t.Fatalf("keys.Generate goodID: %v", err)
	}
	goodAuth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     goodID,
		PreAuthKey:   validPAK,
		ControllerID: "controller.test",
		NetworkID:    netID.String(),
		ClientOpID:   []byte("synthetic-canary-good-op"),
	})
	if err != nil {
		t.Fatalf("NewEnrollAuthenticator good: %v", err)
	}
	stGood, chGood, verGood, err := u135EnrollChallenge(ctx, client, goodAuth)
	if err != nil {
		t.Fatalf("u135EnrollChallenge good: %v", err)
	}
	proofGood, err := goodAuth.SignChallenge(ctx, verGood, chGood)
	if err != nil {
		t.Fatalf("SignChallenge good: %v", err)
	}
	if err := stGood.Send(proofGood); err != nil {
		t.Fatalf("send good enroll: %v", err)
	}
	enrollResp, err := stGood.Recv()
	if err != nil {
		t.Fatalf("good enroll recv: %v", err)
	}
	nodeID := enrollResp.GetEnrollResult().GetSelf().GetNodeId()
	if nodeID == "" {
		t.Fatal("good enroll returned empty node ID")
	}

	// 4. Clean shutdown on context cancel.
	stopServe()
	<-doneCh
	if serveCode != admin.ExitOK {
		t.Fatalf("admin serve clean shutdown exit: %d", serveCode)
	}

	logOutput := stderr.String()
	capPub := capID.PublicKeys().Machine
	goodPub := goodID.PublicKeys().Machine
	badPub := badID.PublicKeys().Machine
	tlsKeyDER, err := x509.MarshalPKCS8PrivateKey(pki.serverCert.PrivateKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	assertSanitizedControllerEvents(t, logOutput, []string{
		"event=history_epoch outcome=success reason=none",
		"event=listen outcome=success reason=none",
		"event=start outcome=success reason=none",
		"event=challenge_rejected outcome=failure reason=resource_exhausted",
		"event=auth_rejected outcome=failure reason=unauthenticated",
		"event=shutdown outcome=success reason=none",
	}, []string{
		hex.EncodeToString(pepRaw[:]),
		base64.StdEncoding.EncodeToString(tlsKeyDER),
		validPAK.WireValue(),
		wrongPAK.WireValue(),
		canaryClientOp,
		"synthetic-canary-cap-op",
		"synthetic-canary-good-op",
		"controller.test",
		"127.0.0.1",
		listenAddr,
		listenPort,
		netID.String(),
		nodeID,
		hex.EncodeToString(capPub[:]),
		hex.EncodeToString(goodPub[:]),
		hex.EncodeToString(badPub[:]),
	})
}

// AB-21: replace only OS custody so the real admin command and runtime run on
// every host, without root-dependent skips or synthetic runtime wiring.
type eventServeHostGuard struct {
	admin.HostGuard
	secret pepper.Secret
}

func (g eventServeHostGuard) LoadPepper(string, string) (pepper.Secret, error) {
	return g.secret, nil
}

// AB-21: the production entrypoint must log early startup refusal too, without
// printing supplied paths or treating help as a failed startup.
func TestAB21_ControllerServeCommandEarlyEvents(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := admin.Run(t.Context(), []string{"serve", "--tls-cert", "synthetic-canary-cert-path",
		"--tls-key", "synthetic-canary-key-path"}, &stdout, &stderr, "test")
	if code == admin.ExitOK {
		t.Fatal("invalid startup unexpectedly succeeded")
	}
	output := stderr.String()
	var events []string
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "component=zedhub-controller") {
			events = append(events, line)
		}
	}
	if len(events) != 1 {
		t.Fatalf("startup event count = %d, want 1", len(events))
	}
	assertSanitizedControllerEvents(t, strings.Join(events, "\n"), []string{
		"event=start outcome=failure reason=failure",
	}, nil)
	for _, canary := range []string{"synthetic-canary-cert-path", "synthetic-canary-key-path"} {
		if strings.Contains(output, canary) {
			t.Fatal("startup diagnostic leaked synthetic canary")
		}
	}
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(t.Context(), []string{"serve", "--help"}, &stdout, &stderr,
		"test", admin.Options{HostGuard: admin.NewHostGuardForTesting(func() int { return 0 })})
	if code != admin.ExitOK || stderr.Len() != 0 {
		t.Fatalf("help exit=%d diagnostic=%q", code, stderr.String())
	}
}

type failingServeEpochRepo struct {
	store.Repository
	err error
}

func (r *failingServeEpochRepo) NextHistoryEpoch(context.Context) (uint64, error) {
	return 0, r.err
}

// AB-21: failure paths during history epoch reservation and listener binding must
// emit fixed categories and never leak dependency errors or addresses.
func TestAB21_ControllerServeFailureEventsSanitized(t *testing.T) {
	ctx := t.Context()
	pki := newSyntheticPKI(t, "controller.test")
	pep := pepper.FromBytes(random32(t))

	t.Run("history_epoch_failure", func(t *testing.T) {
		const canary = "synthetic-epoch-db-canary-secret"
		var stderr bytes.Buffer
		err := serve.Run(ctx, serve.Config{
			ControllerID: "controller.test",
			Repo:         &failingServeEpochRepo{err: errors.New(canary)},
			Pepper:       pep,
			Certificates: []tls.Certificate{pki.serverCert},
			ListenAddr:   "127.0.0.1:0",
			Stderr:       &stderr,
		})
		if err == nil {
			t.Fatal("expected history epoch failure")
		}
		assertSanitizedControllerEvents(t, stderr.String(), []string{
			"event=history_epoch outcome=failure reason=failure",
			"event=start outcome=failure reason=failure",
		}, []string{canary, "controller.test", "127.0.0.1"})
	})

	t.Run("listen_failure", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "controller.db")
		repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		defer func() { _ = repo.Close() }()

		const canaryHost = "203.0.113.99:99999"
		var stderr bytes.Buffer
		err = serve.Run(ctx, serve.Config{
			ControllerID: "controller.test",
			Repo:         repo,
			Pepper:       pep,
			Certificates: []tls.Certificate{pki.serverCert},
			ListenAddr:   canaryHost,
			Stderr:       &stderr,
		})
		if err == nil {
			t.Fatal("expected listen failure")
		}
		assertSanitizedControllerEvents(t, stderr.String(), []string{
			"event=history_epoch outcome=success reason=none",
			"event=listen outcome=failure reason=failure",
			"event=start outcome=failure reason=failure",
		}, []string{canaryHost, "203.0.113.99", "99999", "controller.test"})
	})
}

func assertSanitizedControllerEvents(t *testing.T, output string, wantSnippets []string, forbiddenCanaries []string) {
	t.Helper()
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		t.Fatal("expected controller event lines, got empty output")
	}
	for _, canary := range forbiddenCanaries {
		if canary != "" && strings.Contains(output, canary) {
			t.Fatalf("controller event log leaked forbidden value %q in:\n%s", canary, output)
		}
	}
	for _, want := range wantSnippets {
		if !strings.Contains(output, want) {
			t.Fatalf("missing expected event %q in:\n%s", want, output)
		}
	}

	allowedKeys := map[string]struct{}{
		"time": {}, "level": {}, "msg": {}, "component": {},
		"event": {}, "outcome": {}, "reason": {},
	}
	allowedEvents := map[string]struct{}{
		"start": {}, "history_epoch": {}, "listen": {},
		"challenge_rejected": {}, "auth_rejected": {},
		"stream_open": {}, "stream_close": {}, "netmap_publish": {},
		"shutdown": {},
	}
	allowedOutcomes := map[string]struct{}{"success": {}, "failure": {}}
	allowedReasons := map[string]struct{}{
		"none": {}, "canceled": {}, "deadline": {}, "eof": {},
		"resource_exhausted": {}, "queue_overflow": {}, "unauthenticated": {},
		"permission_denied": {}, "invalid_argument": {}, "failed_precondition": {},
		"unavailable": {}, "aborted": {}, "failure": {},
	}

	for _, line := range strings.Split(trimmed, "\n") {
		if len(line) > 400 {
			t.Fatalf("oversized controller event line (%d bytes): %s", len(line), line)
		}
		fields := parseSlogTextFields(t, line)
		if len(fields) != len(allowedKeys) {
			t.Fatalf("unexpected field count %d in line %q: %v", len(fields), line, fields)
		}
		for k := range fields {
			if _, ok := allowedKeys[k]; !ok {
				t.Fatalf("disallowed field %q in line %q", k, line)
			}
		}
		if fields["msg"] != "controller event" || fields["component"] != "zedhub-controller" {
			t.Fatalf("unexpected header fields in line %q: %v", line, fields)
		}
		if _, ok := allowedEvents[fields["event"]]; !ok {
			t.Fatalf("disallowed event %q in line %q", fields["event"], line)
		}
		if _, ok := allowedOutcomes[fields["outcome"]]; !ok {
			t.Fatalf("disallowed outcome %q in line %q", fields["outcome"], line)
		}
		if _, ok := allowedReasons[fields["reason"]]; !ok {
			t.Fatalf("disallowed reason %q in line %q", fields["reason"], line)
		}
	}
}

func parseSlogTextFields(t *testing.T, line string) map[string]string {
	t.Helper()
	fields := make(map[string]string)
	i := 0
	for i < len(line) {
		for i < len(line) && line[i] == ' ' {
			i++
		}
		if i >= len(line) {
			break
		}
		eq := strings.IndexByte(line[i:], '=')
		if eq <= 0 {
			t.Fatalf("malformed slog field in %q at %d", line, i)
		}
		key := line[i : i+eq]
		i += eq + 1
		if i < len(line) && line[i] == '"' {
			i++
			start := i
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) {
					i += 2
					continue
				}
				i++
			}
			if i >= len(line) {
				t.Fatalf("unterminated quoted value in %q", line)
			}
			fields[key] = line[start:i]
			i++
		} else {
			start := i
			for i < len(line) && line[i] != ' ' {
				i++
			}
			fields[key] = line[start:i]
		}
	}
	return fields
}
