package serve

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func testServeCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "zedhub-serve-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

type cancelOnReadyWriter struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (w *cancelOnReadyWriter) Write(p []byte) (int, error) {
	n, err := w.Buffer.Write(p)
	w.cancel()
	return n, err
}

func TestAB21_EventLoggerHistoryEpochAndShutdown(t *testing.T) {
	var out bytes.Buffer
	events := NewEventLogger(&out)
	canary := "synthetic-serve-canary\nlevel=INFO event=forged"
	events.HistoryEpoch(nil)
	events.HistoryEpoch(errors.New(canary))
	events.Shutdown(nil)
	events.Shutdown(errors.New(canary))

	got := out.String()
	if strings.Contains(got, "synthetic") || strings.Contains(got, "forged") {
		t.Fatalf("event log leaked canary: %q", got)
	}
	for _, want := range []string{
		"event=history_epoch outcome=success reason=none",
		"event=history_epoch outcome=failure reason=failure",
		"event=shutdown outcome=success reason=none",
		"event=shutdown outcome=failure reason=failure",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}

func TestAB21_RunEmitsLifecycleEventsAndRejectsBadConfig(t *testing.T) {
	ctx := t.Context()
	cert := testServeCertificate(t)
	var pepBytes [pepper.Size]byte
	copy(pepBytes[:], "0123456789abcdef0123456789abcdef")
	pep := pepper.FromBytes(pepBytes)

	t.Run("missing_repo_emits_start_failure", func(t *testing.T) {
		var stderr bytes.Buffer
		err := Run(ctx, Config{
			ControllerID: "controller.test",
			Pepper:       pep,
			Certificates: []tls.Certificate{cert},
			Stderr:       &stderr,
		})
		if !errors.Is(err, store.ErrInvalidInput) {
			t.Fatalf("Run() err = %v, want ErrInvalidInput", err)
		}
		if !strings.Contains(stderr.String(), "event=start outcome=failure reason=failure") {
			t.Fatalf("missing start failure event in %q", stderr.String())
		}
	})

	t.Run("clean_start_and_shutdown", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "controller.db")
		repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		defer func() {
			if err := repo.Close(); err != nil {
				t.Errorf("close test repository: %v", err)
			}
		}()

		// P1-06: stop at readiness so slow storage cannot consume a startup timer.
		runCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stdout := cancelOnReadyWriter{cancel: cancel}
		var stderr bytes.Buffer
		if err := Run(runCtx, Config{
			ControllerID: "controller.test",
			Repo:         repo,
			Pepper:       pep,
			Certificates: []tls.Certificate{cert},
			ListenAddr:   "127.0.0.1:0",
			Stdout:       &stdout,
			Stderr:       &stderr,
		}); err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		if stdout.String() != "zedhub-controller listening on configured address (TLS 1.3)\n" {
			t.Fatalf("missing readiness line in stdout: %q", stdout.String())
		}
		for _, want := range []string{
			"event=history_epoch outcome=success reason=none",
			"event=listen outcome=success reason=none",
			"event=start outcome=success reason=none",
			"event=shutdown outcome=success reason=none",
		} {
			if !strings.Contains(stderr.String(), want) {
				t.Fatalf("missing %q in stderr: %q", want, stderr.String())
			}
		}
		if strings.Contains(stderr.String(), "127.0.0.1") || strings.Contains(stderr.String(), "controller.test") {
			t.Fatalf("event log leaked address or identity: %q", stderr.String())
		}
	})

	t.Run("lifecycle_failure_sanitized", func(t *testing.T) {
		const canary = "synthetic-lifecycle-secret-canary"
		srv := &stubLifecycleServer{serveErr: errors.New(canary), shutdownErr: errors.New(canary)}
		pub := &stubLifecyclePublisher{}
		err := runLifecycle(ctx, srv, pub, nil)
		if !errors.Is(err, store.ErrStorage) || strings.Contains(err.Error(), canary) {
			t.Fatalf("runLifecycle leaked or misclassified error: %v", err)
		}
		var out bytes.Buffer
		NewEventLogger(&out).Shutdown(err)
		if !strings.Contains(out.String(), "event=shutdown outcome=failure reason=failure") || strings.Contains(out.String(), canary) {
			t.Fatalf("unexpected shutdown event: %q", out.String())
		}
	})
}

type stubLifecycleServer struct {
	serveErr    error
	shutdownErr error
}

func (s *stubLifecycleServer) Serve(context.Context, net.Listener) error { return s.serveErr }
func (s *stubLifecycleServer) Shutdown(context.Context) error            { return s.shutdownErr }

type stubLifecyclePublisher struct{}

func (p *stubLifecyclePublisher) Run(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}
