package abuse

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/serve"
)

// AB-21: ordinary text can be sensitive even when it matches no secret pattern.
const hygieneCanary = "opaque-hygiene-canary.invalid"

type hygieneConn struct {
	net.Conn
	fail string
}

func (c hygieneConn) Close() error { return nil }
func (c hygieneConn) SetDeadline(time.Time) error {
	if c.fail == "deadline" {
		return errors.New(hygieneCanary)
	}
	return nil
}
func (c hygieneConn) Write(b []byte) (int, error) {
	if c.fail == "write" {
		return 0, errors.New(hygieneCanary)
	}
	return len(b), nil
}
func (c hygieneConn) Read([]byte) (int, error) { return 0, errors.New(hygieneCanary) }

func TestAB21_LogHygieneLocalDependencies(t *testing.T) {
	for _, phase := range []string{"dial", "deadline", "write", "read"} {
		t.Run(phase, func(t *testing.T) {
			cause := &net.OpError{Op: "dial", Net: "unix", Err: fmt.Errorf("%s: %w", hygieneCanary, syscall.EACCES)}
			c := localclient.Client{DialContext: func(context.Context, string, string) (net.Conn, error) {
				if phase == "dial" {
					return nil, cause
				}
				return hygieneConn{fail: phase}, nil
			}}
			_, err := c.Call(context.Background(), "/credentials/"+hygieneCanary, "status", struct{}{})
			if err == nil {
				t.Fatal("dependency failure accepted")
			}
			if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), hygieneCanary) {
				t.Fatal("dependency text exposed")
			}
			if phase == "dial" && !errors.Is(err, syscall.EACCES) {
				t.Fatal("permission classification lost")
			}
		})
	}
	_, err := localclient.ReadResponse(hygieneConn{})
	if err == nil || strings.Contains(err.Error(), hygieneCanary) {
		t.Fatal("response reader exposed dependency text")
	}
}

func TestAB21_LogHygieneProxyFormatting(t *testing.T) {
	p := control.ProxyConfig{ProxyURL: "https://" + hygieneCanary, ProxyHost: hygieneCanary, ProxyAddr: hygieneCanary + ":443"}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("proxy", "config", p)
	for _, out := range []string{fmt.Sprint(p), fmt.Sprintf("%+v", p), fmt.Sprintf("%#v", p), logs.String()} {
		if strings.Contains(out, hygieneCanary) {
			t.Fatal("proxy diagnostic exposed address")
		}
	}
}

type hygieneCaller struct{ err error }

func (c hygieneCaller) Call(context.Context, string, string, any) (json.RawMessage, error) {
	return nil, c.err
}

func TestAB21_LogHygieneFailureBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"enrollment", &localclient.RemoteError{Code: "ENROLLMENT_FAILED"}},
		{"control-dial", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(hygieneCanary)}},
		{"tls", &x509.HostnameError{Certificate: &x509.Certificate{}, Host: hygieneCanary}},
		{"local-api", errors.New(hygieneCanary)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			r := cli.Runner{Stdout: &out, Stderr: &diagnostics, Caller: hygieneCaller{tc.err}}
			if code := r.Run(context.Background(), []string{"up"}); code == 0 {
				t.Fatal("failure reported success")
			}
			serve.NewEventLogger(&diagnostics).Start(tc.err)
			if strings.Contains(out.String()+diagnostics.String(), hygieneCanary) {
				t.Fatal("failure output exposed canary")
			}
		})
	}
	var out, diagnostics bytes.Buffer
	code := admin.RunWithOptions(context.Background(), []string{"admin", "network", "list", "--db", "/credentials/" + hygieneCanary}, &out, &diagnostics, "test", admin.Options{HostGuard: admin.NewHostGuardForTesting(func() int { return 1000 })})
	if code != admin.ExitDenied || strings.Contains(out.String()+diagnostics.String(), hygieneCanary) {
		t.Fatal("admin denial exposed input or wrong exit")
	}
	if _, err := control.Enroll(context.Background(), control.EnrollmentConfig{ControllerURL: "https://" + hygieneCanary}); err == nil || strings.Contains(err.Error(), hygieneCanary) {
		t.Fatal("enrollment validation exposed input")
	}
}
