package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/cli/localclient"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ADR-113: removing either the configured-address check or the persisted-address
// check must permit a request to the recording controller and fail these tests.
func TestAB01_ControllerFlag_BindingSurvivesEnrollmentAndRestart(t *testing.T) {
	for _, configured := range []bool{false, true} {
		name := "address-from-flag"
		if configured {
			name = "address-from-config"
		}
		t.Run(name, func(t *testing.T) {
			g := newEnrollGapHarness(t, "100.64.181.0/24", 3600)
			// AB-01: keep the real controller-issued identity unexpired at the
			// agent's wall clock; the shared harness starts at a fixed earlier date.
			g.clock.Advance(time.Since(g.clock.Now()))
			_, key := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
			secret := key.WireValue()
			var requests atomic.Int64
			other := u181TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusForbidden)
			}))
			roots := g.pki.caPool.Clone()
			roots.AddCert(other.Certificate())
			id, err := keys.Generate()
			if err != nil {
				t.Fatal("generate node identity")
			}
			store := &enrollFlowStore{}
			initial := &enrollFlowInitial{store: store}
			address := "https://" + g.addr
			cfg := enrollflow.Config{
				ControllerID: "controller.test", RootCAs: roots,
				Identity: id, IdentityStore: store, ProtectedRecord: initial,
				Enroll: func(ctx context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
					if store.pending == nil {
						t.Fatal("enrollment sent before pending binding existed")
					}
					u181AssertBoundJSON(t, *store.pending, address)
					return control.Enroll(ctx, cfg)
				},
			}
			if configured {
				cfg.ControllerURL = address
			}
			p, err := enrollflow.New(cfg)
			if err != nil {
				t.Fatal("preparer refused optional configured controller address (ADR-113)")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if configured {
				u181RunUp(t, ctx, p, other.URL, g.netA.NetworkID.String(), secret, 2)
				if store.pending != nil || store.record != nil {
					t.Fatal("configured-address mismatch mutated enrollment state")
				}
			}
			u181RunUp(t, ctx, p, address, g.netA.NetworkID.String(), secret, 0)
			if store.record == nil || store.pending != nil {
				t.Fatal("real enrollment did not publish completed identity")
			}
			u181AssertBoundJSON(t, *store.record, address)
			data, err := identity.Encode(*store.record)
			if err != nil {
				t.Fatal("encode completed binding")
			}
			restored, err := identity.Parse(data)
			if err != nil {
				t.Fatal("reload completed binding")
			}
			// ADR-113: restart without controllerURL must use identity.json,
			// not the earlier Preparer object's in-memory configured origin.
			store = &enrollFlowStore{record: restored}
			cfg.ControllerURL = ""
			cfg.IdentityStore = store
			cfg.ProtectedRecord = &enrollFlowInitial{store: store}
			cfg.Enroll = func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
				return nil, errors.New("unexpected reenrollment after identity reload")
			}
			restarted, err := enrollflow.New(cfg)
			if err != nil {
				t.Fatal("restart refused stored controller address")
			}
			u181RunUp(t, ctx, restarted, other.URL, "", secret, 2)
			u181RunUp(t, ctx, restarted, "", "", "", 0)
			u181AssertBoundJSON(t, *store.record, address)
			if requests.Load() != 0 {
				t.Fatal("different controller received a request despite binding")
			}
		})
	}
}

// ADR-105/ADR-113: an ambiguous response must not let the next process rebind
// the pending operation and send its resupplied credential somewhere else.
func TestAB01_ControllerFlag_PendingRetryCannotChangeAddress(t *testing.T) {
	g := newEnrollGapHarness(t, "100.64.182.0/24", 3600)
	g.clock.Advance(time.Since(g.clock.Now()))
	_, key := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
	secret := key.WireValue()
	var requests atomic.Int64
	other := u181TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	roots := g.pki.caPool.Clone()
	roots.AddCert(other.Certificate())
	id, err := keys.Generate()
	if err != nil {
		t.Fatal("generate node identity")
	}
	store := &enrollFlowStore{}
	address := "https://" + g.addr
	cfg := enrollflow.Config{
		ControllerID: "controller.test", RootCAs: roots, Identity: id,
		IdentityStore: store, ProtectedRecord: &enrollFlowInitial{store: store},
		Enroll: func(ctx context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			if _, err := control.Enroll(ctx, cfg); err != nil {
				return nil, err
			}
			// ADR-032: simulate losing the response after the real controller
			// consumed the single-use credential; the retry must be idempotent.
			return nil, errors.New("synthetic lost enrollment response")
		},
	}
	p, err := enrollflow.New(cfg)
	if err != nil {
		t.Fatal("preparer refused address from flag")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	u181RunUp(t, ctx, p, address, g.netA.NetworkID.String(), secret, 5)
	if store.pending == nil || store.record != nil {
		t.Fatal("ambiguous enrollment lost pending state or published identity")
	}
	u181AssertBoundJSON(t, *store.pending, address)
	data, err := identity.EncodePending(*store.pending)
	if err != nil {
		t.Fatal("encode pending binding")
	}
	pending, err := identity.ParsePending(data)
	if err != nil {
		t.Fatal("reload pending binding")
	}
	store = &enrollFlowStore{pending: pending}
	cfg.IdentityStore = store
	cfg.ProtectedRecord = &enrollFlowInitial{store: store}
	cfg.Enroll = control.Enroll
	restarted, err := enrollflow.New(cfg)
	if err != nil {
		t.Fatal("restart refused pending binding")
	}
	u181RunUp(t, ctx, restarted, other.URL, g.netA.NetworkID.String(), secret, 2)
	u181RunUp(t, ctx, restarted, "", g.netA.NetworkID.String(), secret, 0)
	if requests.Load() != 0 || store.record == nil || store.pending != nil {
		t.Fatal("pending retry changed destination or failed to recover enrollment")
	}
	u181AssertBoundJSON(t, *store.record, address)
}

// AB-01/AB-21: a trusted bound HTTPS endpoint may redirect, but the real
// enrollment transport must fail rather than contact that second address.
func TestAB01_ControllerFlag_EnrollmentDoesNotFollowHTTPSRedirect(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var redirected, sourceRequests atomic.Int64
			other := u181TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				redirected.Add(1)
				w.WriteHeader(http.StatusForbidden)
			}))
			bound := u181TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sourceRequests.Add(1)
				http.Redirect(w, r, other.URL, code)
			}))
			roots := x509.NewCertPool()
			// AB-01: both endpoints are trusted so a zero redirect count is
			// evidence of address binding, not a failed destination TLS check.
			roots.AddCert(bound.Certificate())
			roots.AddCert(other.Certificate())
			id, err := keys.Generate()
			if err != nil {
				t.Fatal("generate node identity")
			}
			store := &enrollFlowStore{}
			p, err := enrollflow.New(enrollflow.Config{
				ControllerURL: bound.URL, ControllerID: "controller.test",
				RootCAs: roots, Identity: id, IdentityStore: store,
				ProtectedRecord: &enrollFlowInitial{store: store},
			})
			if err != nil {
				t.Fatal("construct bound enrollment flow")
			}
			secret := string(validEnrollFlowKey(t))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			u181RunUp(t, ctx, p, bound.URL, enrollFlowNetwork, secret, 5)
			if sourceRequests.Load() == 0 || redirected.Load() != 0 {
				t.Fatal("redirect was not exercised or another controller received a request")
			}
			if store.record != nil || store.pending == nil {
				t.Fatal("redirect published identity or lost the pending retry binding")
			}
		})
	}
}

// AB-21: rejecting userinfo must happen before local RPC or credential handoff,
// and neither human nor JSON-mode diagnostics may reproduce attacker input.
func TestAB21_ControllerFlag_UserinfoNeverReachesOutputOrLocalRPC(t *testing.T) {
	secret := string(validEnrollFlowKey(t))
	for _, machine := range []bool{false, true} {
		var out, errout bytes.Buffer
		userinfo := "https://synthetic-user:synthetic-password@controller.example/"
		r := cli.Runner{
			Stdin: strings.NewReader(secret + "\n"), Stdout: &out, Stderr: &errout,
			Caller: cliCaller(func(context.Context, string, string, any) (json.RawMessage, error) {
				t.Fatal("URL userinfo reached local RPC")
				return nil, nil
			}),
		}
		args := []string{"up", "--controller", userinfo, "--network", enrollFlowNetwork, "--preauth-key-stdin"}
		if machine {
			args = append(args, "--json")
		}
		if r.Run(context.Background(), args) != 2 {
			t.Fatal("URL userinfo was not refused as an invalid argument")
		}
		u181AssertNoCanaries(t, out.String()+errout.String(), secret, userinfo, "synthetic-user", "synthetic-password")
	}
}

func u181RunUp(t *testing.T, ctx context.Context, p *enrollflow.Preparer, address, network, secret string, want int) {
	t.Helper()
	var out, errout bytes.Buffer
	var borrowed []byte
	r := cli.Runner{
		Stdin: strings.NewReader(secret + "\n"), Stdout: &out, Stderr: &errout,
		Caller: cliCaller(func(ctx context.Context, _, method string, payload any) (json.RawMessage, error) {
			up, ok := payload.(*cli.UpPayload)
			if !ok || method != "up" {
				t.Fatal("CLI lost enrollment handoff")
			}
			borrowed = up.PreauthKey
			if err := p.PrepareUp(ctx, up.ControllerURL, up.NetworkID, up.PreauthKey); err != nil {
				u181AssertNoCanaries(t, err.Error(), secret)
				var coded interface{ LocalErrorCode() string }
				if !errors.As(err, &coded) {
					return nil, err
				}
				return nil, &localclient.RemoteError{Code: coded.LocalErrorCode()}
			}
			return json.RawMessage(`{"state":"connected"}`), nil
		}),
	}
	args := []string{"up"}
	if address != "" {
		args = append(args, "--controller", address)
	}
	if network != "" {
		args = append(args, "--network", network)
	}
	if secret != "" {
		args = append(args, "--preauth-key-stdin")
	}
	got := r.Run(ctx, args)
	u181AssertNoCanaries(t, out.String()+errout.String(), secret)
	if got != want {
		t.Fatalf("up exit code = %d, want %d", got, want)
	}
	if secret != "" && len(borrowed) == 0 {
		t.Fatal("CLI did not hand off supplied credential")
	}
	for _, b := range borrowed {
		if b != 0 {
			t.Fatal("credential retained after bound up operation")
		}
	}
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("AB-21 enrollment boundary", "preparer", p)
	u181AssertNoCanaries(t, logs.String()+fmt.Sprintf("%+v %#v", p, p), secret)
}

func u181AssertBoundJSON(t *testing.T, value any, want string) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal("marshal bound identity")
	}
	var binding struct {
		ControllerURL string `json:"controller_url"`
	}
	if json.Unmarshal(data, &binding) != nil || binding.ControllerURL == "" {
		t.Fatal("durable enrollment binding omitted controller_url (ADR-113)")
	}
	gotEndpoint, err := control.ParseControllerURL(binding.ControllerURL)
	if err != nil {
		t.Fatal("durable controller address invalid")
	}
	wantEndpoint, err := control.ParseControllerURL(want)
	if err != nil || gotEndpoint.Origin != wantEndpoint.Origin {
		t.Fatal("durable address differs from enrollment destination")
	}
}

func u181AssertNoCanaries(t *testing.T, output string, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		if canary != "" && strings.Contains(output, canary) {
			t.Fatal("credential or URL userinfo leaked")
		}
	}
}

func u181TLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.EnableHTTP2 = true
	s.Config.ReadHeaderTimeout = time.Second
	s.Config.ReadTimeout = 5 * time.Second
	s.Config.WriteTimeout = 5 * time.Second
	s.Config.IdleTimeout = 5 * time.Second
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}
