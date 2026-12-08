package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB21_ControlTransport_NoSecretsInTransportDiagnostics(t *testing.T) {
	canaryPass := "SYNTHETIC_SECRET_ab21_proxy_pass"
	creds, err := agentctl.NewBasicProxyCredentials("ab21-proxy-user", canaryPass)
	if err != nil {
		t.Fatal(err)
	}

	// Force a failed proxy dial and capture formatted creds, proxy config, errors, and slog.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	proxyCfg, err := agentctl.ParseProxyConfig([]byte(`{"url":"http://`+deadAddr+`","credentialsFile":"/etc/zedhub/proxy.creds"}`), creds)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://controller.test:443",
		Proxy:         proxyCfg,
		DialTimeout:   500 * time.Millisecond,
		Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID),
		NetmapHandler: &mockAgentNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	dialErr := cli.DialAndRunOnce(context.Background())
	if dialErr == nil {
		t.Fatal("expected dial error against closed proxy")
	}

	preKey, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	logger.Error("transport failed", "err", dialErr, "proxy", proxyCfg, "creds", creds, "preauth", preKey, "status", cli.Status())

	allOut := strings.Join([]string{
		dialErr.Error(),
		fmt.Sprintf("%+v", proxyCfg),
		fmt.Sprintf("%+v", creds),
		fmt.Sprintf("%+v", preKey),
		fmt.Sprintf("%+v", cli.Status()),
		logBuf.String(),
	}, "\n")

	for _, secret := range []string{canaryPass, "ab21-proxy-user", preKey.WireValue()} {
		if strings.Contains(allOut, secret) {
			t.Fatalf("secret leaked in transport diagnostic output")
		}
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(allOut)); err != nil {
		t.Fatalf("secret scanner flagged transport diagnostic output: %v", err)
	}
}

func TestAB21_ControlTransport_AdmissionCountersRedacted(t *testing.T) {
	adm := transport.NewAdmissionController(nil)
	canaryAddr := netip.MustParseAddr("198.51.100.77")
	var canaryKey [32]byte
	copy(canaryKey[:], "SYNTHETIC_SECRET_ab21_machinekey")

	relTLS, _ := adm.AcquireTLSHandshake(canaryAddr, true)
	if relTLS != nil {
		relTLS()
	}
	relHello, _ := adm.AdmitHelloChallenge(canaryAddr, true)
	if relHello != nil {
		relHello()
	}
	_ = adm.AdmitChallengeIdentity(canaryKey)
	relProof, _ := adm.AcquireProofVerification(canaryKey)
	if relProof != nil {
		relProof()
	}

	snap := adm.Snapshot()
	rendered := fmt.Sprintf("%+v", snap)
	for _, sensitive := range []string{canaryAddr.String(), "SYNTHETIC_SECRET", abCtrlNodeUUID, abCtrlNetUUID} {
		if strings.Contains(rendered, sensitive) {
			t.Fatalf("admission snapshot leaked sensitive value %q: %s", sensitive, rendered)
		}
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(rendered)); err != nil {
		t.Fatalf("secret scanner flagged admission snapshot: %v", err)
	}

	_ = tls.VersionTLS13
	_ = controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE
}
