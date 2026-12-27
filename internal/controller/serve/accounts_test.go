package serve

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
)

const testOrigin = "https://vpn.example.test"

func TestAB25_LoginThroughTheControllerListener(t *testing.T) {
	repo := openRelayTestRepo(t)
	hasher, err := password.New()
	if err != nil {
		t.Fatal(err)
	}
	const phrase = "synthetic pass phrase"
	hash, err := hasher.Hash(t.Context(), []byte(phrase))
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if _, err := repo.CreateUser(t.Context(), store.CreateUserParams{
		UserID: id, Username: "alice", PasswordHash: hash, NowUnix: now, Audit: relayTestAudit(store.AuditActionUserCreate, now),
	}); err != nil {
		t.Fatal(err)
	}
	cert := testServeCertificate(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	cfg := relayTestConfig(repo, cert)
	var log bytes.Buffer
	cfg.ListenAddr, cfg.Stderr = addr, &log
	cfg.Accounts = &AccountsConfig{TOTPKey: pepper.FromBytes([pepper.Size]byte{9}), PublicOrigin: testOrigin}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}}
	send := func(method, path, body string, cookies []*http.Cookie) *http.Response {
		t.Helper()
		var res *http.Response
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			req, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", testOrigin)
			req.Header.Set("Content-Type", "application/json")
			for _, c := range cookies {
				req.AddCookie(c)
			}
			if res, err = client.Do(req); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res
	}
	if res := send("POST", "/api/v1/auth/login", `{"username":"alice","password":"wrong"}`, nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d", res.StatusCode)
	}
	res := send("POST", "/api/v1/auth/login", `{"username":"alice","password":"`+phrase+`"}`, nil)
	if res.StatusCode != http.StatusOK || res.ProtoMajor != 2 {
		t.Fatalf("login = %d over HTTP/%d", res.StatusCode, res.ProtoMajor)
	}
	var session []*http.Cookie
	for _, c := range res.Cookies() {
		if c.MaxAge > 0 {
			session = append(session, c)
		}
	}
	if res := send("GET", "/api/v1/me", "", session); res.StatusCode != http.StatusOK {
		t.Fatalf("me = %d", res.StatusCode)
	}
	if res := send("GET", "/api/v1/me", "", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("me without a session = %d", res.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve ended with %v", err)
	}
	if out := log.String(); !strings.Contains(out, "event=api_auth_login") || strings.Contains(out, phrase) || strings.Contains(out, "alice") {
		t.Fatalf("operational log is wrong:\n%s", out)
	}
}

func TestAB22_TOTPKeyMustDifferFromPepper(t *testing.T) {
	for name, key := range map[string]pepper.Secret{"same": relayTestConfig(nil, tls.Certificate{}).Pepper, "missing": {}} {
		t.Run(name, func(t *testing.T) {
			cfg := relayTestConfig(openRelayTestRepo(t), testServeCertificate(t))
			cfg.Accounts = &AccountsConfig{TOTPKey: key, PublicOrigin: testOrigin}
			if err := Run(t.Context(), cfg); err == nil {
				t.Fatal("the controller started")
			}
		})
	}
}
