//go:build linux || windows

package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/preauthkey"
)

type encodedSecret struct {
	encoding string
	value    []byte
}

func secretEncodings(raw []byte) []encodedSecret {
	hexLower := hex.EncodeToString(raw)
	// fmt prints a byte array as numbers.
	decimal := strings.Trim(fmt.Sprintf("%d", raw), "[]")
	return []encodedSecret{
		{encoding: "raw", value: raw},
		{encoding: "hex-lower", value: []byte(hexLower)},
		{encoding: "hex-upper", value: []byte(strings.ToUpper(hexLower))},
		{encoding: "base64-std", value: []byte(base64.StdEncoding.EncodeToString(raw))},
		{encoding: "base64-raw-std", value: []byte(base64.RawStdEncoding.EncodeToString(raw))},
		{encoding: "base64-url", value: []byte(base64.URLEncoding.EncodeToString(raw))},
		{encoding: "decimal", value: []byte(decimal)},
		{encoding: "go-syntax", value: []byte(strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", raw), "[]byte{"), "}"))},
		{encoding: "base64-raw-url", value: []byte(base64.RawURLEncoding.EncodeToString(raw))},
	}
}

func findEncodedSecret(haystack, secret []byte) (string, bool) {
	for _, enc := range secretEncodings(secret) {
		if len(enc.value) > 0 && bytes.Contains(haystack, enc.value) {
			return enc.encoding, true
		}
	}
	return "", false
}

// recordingTLSProxy terminates TLS 1.3 h2 from the agent, records every
// decrypted plaintext byte sent to the controller, and forwards it over a new
// TLS 1.3 h2 connection to the real transport.Server.
type recordingTLSProxy struct {
	ln       net.Listener
	upstream string
	pki      abPKI

	mu       sync.Mutex
	recorded bytes.Buffer
	wg       sync.WaitGroup
}

func startRecordingTLSProxy(t *testing.T, upstream string, pki abPKI) *recordingTLSProxy {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2"},
		Certificates: []tls.Certificate{pki.serverCert},
	})
	if err != nil {
		t.Fatalf("start recording TLS proxy: %v", err)
	}
	p := &recordingTLSProxy{ln: ln, upstream: upstream, pki: pki}
	p.wg.Add(1)
	go p.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		p.wg.Wait()
	})
	return p
}

func (p *recordingTLSProxy) Addr() string { return p.ln.Addr().String() }

func (p *recordingTLSProxy) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.recorded.Write(b)
}

func (p *recordingTLSProxy) Recorded() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.recorded.Bytes())
}

func (p *recordingTLSProxy) serve() {
	defer p.wg.Done()
	for {
		clientConn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer func() { _ = c.Close() }()
			upConn, err := tls.Dial("tcp", p.upstream, &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    p.pki.caPool,
				ServerName: "127.0.0.1",
				NextProtos: []string{"h2"},
			})
			if err != nil {
				return
			}
			defer func() { _ = upConn.Close() }()

			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = io.Copy(c, upConn)
				_ = c.Close()
			}()
			_, _ = io.Copy(upConn, io.TeeReader(c, p))
			_ = upConn.Close()
			<-done
		}(clientConn)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

// TestAB21_KeyRotation_ScannerDetectsAllEncodings proves the secret scanner
// detects a planted key in raw, hex (lower and upper), and base64 (standard
// and URL, padded and unpadded) encodings without false positives on benign data.
func TestAB21_KeyRotation_ScannerDetectsAllEncodings(t *testing.T) {
	planted := random32(t)
	if enc, found := findEncodedSecret([]byte("benign payload without key material"), planted[:]); found {
		t.Fatalf("scanner false positive on benign data: encoding=%s", enc)
	}
	for _, enc := range secretEncodings(planted[:]) {
		sample := append([]byte("prefix-"), enc.value...)
		sample = append(sample, []byte("-suffix")...)
		if _, found := findEncodedSecret(sample, planted[:]); !found {
			t.Fatalf("scanner failed to detect planted %s encoding", enc.encoding)
		}
	}
}

// TestAB21_KeyRotation_PrivateKeysNeverLeaveNode runs a full node key rotation
// through the real TLS 1.3 control protocol in one process, then scans the
// decrypted bytes sent to the controller, the live SQLite DB and -wal files,
// the controller log, and the agent log for the old, new, and machine private
// keys in raw, hex, and base64 (standard and URL, padded and unpadded) forms.
//
// Catches: agent sending a private key or seed on the wire during enroll or
// rotation, controller persisting private material in SQLite/WAL, or either
// side logging private keys in any standard encoding (AB-21, AB-22).
func TestAB21_KeyRotation_PrivateKeysNeverLeaveNode(t *testing.T) {
	// Prove the scanner catches every required encoding before scanning real output.
	TestAB21_KeyRotation_ScannerDetectsAllEncodings(t)

	stateDir := testKeyStateDir(t)

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = repo.Close() }()

	pepRaw := random32(t)
	pep := pepper.FromBytes(pepRaw)
	// The agent compares the key expiry with the real time.
	nowUnix := time.Now().Unix()

	netID := newID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab21-rotate-net",
		IPv4Prefix:       "100.64.211.0/24",
		IPv6ULAPrefix:    "fd12:3456:0211::/48",
		RequireApproval:  false,
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit:            auditFor(store.AuditActionNetworkCreate, "network", &netID, nowUnix),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	salt, tag, ver, err := store.NewPreAuthVerifierMaterial(pepRaw, []byte(pak.WireValue()))
	if err != nil {
		t.Fatal(err)
	}
	credID := newID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        false,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "host command: test",
		Audit:           auditFor("preauth_key.create", "preauth_credential", &credID, nowUnix),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	h, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "controller.test",
		Repo:         repo,
		Pepper:       pep,
		MonoNow:      time.Now,
		WallNow:      time.Now,
		AllocateIPs:  ipam.AllocateLowestFree,
	})
	if err != nil {
		t.Fatalf("challenge.NewHandler: %v", err)
	}

	var controllerLogs lockedBuffer
	events := serve.NewEventLogger(&controllerLogs)
	pki := newSyntheticPKI(t, "127.0.0.1")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: events.ObserveChallenge(h),
		NetmapStreamer:   &mockNetmapStreamer{},
		ErrorLogWriter:   &controllerLogs,
	})
	proxy := startRecordingTLSProxy(t, ln.Addr().String(), pki)
	proxyURL := "https://" + proxy.Addr()

	// Capture any slog output from the agent side during enrollment and rotation.
	var agentLogs lockedBuffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&agentLogs, nil)))
	defer slog.SetDefault(origLogger)

	oldID, err := keys.LoadOrCreate(stateDir)
	if err != nil {
		t.Fatalf("keys.LoadOrCreate: %v", err)
	}
	oldPub := oldID.PublicKeys()

	machineRec, err := os.ReadFile(filepath.Join(stateDir, "machine.key")) // #nosec G304 -- test state dir.
	if err != nil || len(machineRec) != 8+64 {
		t.Fatalf("read machine.key: len=%d err=%v", len(machineRec), err)
	}
	oldNodeRec, err := os.ReadFile(filepath.Join(stateDir, "node.key")) // #nosec G304 -- test state dir.
	if err != nil || len(oldNodeRec) < 40 {
		t.Fatalf("read node.key: len=%d err=%v", len(oldNodeRec), err)
	}
	oldDiscoRec, err := os.ReadFile(filepath.Join(stateDir, "disco.key")) // #nosec G304 -- test state dir.
	if err != nil || len(oldDiscoRec) < 40 {
		t.Fatalf("read disco.key: len=%d err=%v", len(oldDiscoRec), err)
	}

	enrollCfg := agentctl.EnrollmentConfig{
		ControllerURL: proxyURL,
		RootCAs:       pki.caPool,
		Identity:      oldID,
		PreAuthKey:    pak,
		ControllerID:  "controller.test",
		NetworkID:     netID.String(),
		ClientOpID:    []byte("ab21-rotate-enroll-op"),
	}
	selfEnrolled, err := agentctl.Enroll(ctx, enrollCfg)
	if err != nil {
		t.Fatalf("agentctl.Enroll: %v", err)
	}
	nodeID, err := store.ParseID(selfEnrolled.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}

	nextID, err := oldID.StageNext(stateDir)
	if err != nil {
		t.Fatalf("StageNext: %v", err)
	}
	nextPub := nextID.PublicKeys()
	if nextPub.Machine != oldPub.Machine || nextPub.Node == oldPub.Node || nextPub.Disco == oldPub.Disco {
		t.Fatal("StageNext did not preserve machine key and replace node/disco keys")
	}

	stagedRec, err := os.ReadFile(filepath.Join(stateDir, "keys.next")) // #nosec G304 -- test state dir.
	if err != nil || len(stagedRec) != (8+32+32+8+8)+(8+32+32) {
		t.Fatalf("read keys.next: len=%d err=%v", len(stagedRec), err)
	}

	rotateCfg := agentctl.RotateConfig{
		ControllerURL: proxyURL,
		RootCAs:       pki.caPool,
		Identity:      oldID,
		Next:          nextID,
		ControllerID:  "controller.test",
		NetworkID:     netID.String(),
		NodeID:        nodeID.String(),
	}
	selfRotated, err := agentctl.RotateNodeKey(ctx, rotateCfg)
	if err != nil {
		t.Fatalf("agentctl.RotateNodeKey: %v", err)
	}
	if !bytes.Equal(selfRotated.GetNodePublicKey(), nextPub.Node[:]) {
		t.Fatal("rotated SelfNode did not carry the new node public key")
	}
	if err := keys.CommitNext(stateDir, nextPub.Node); err != nil {
		t.Fatalf("keys.CommitNext: %v", err)
	}
	loadedAfter, err := keys.LoadOrCreate(stateDir)
	if err != nil {
		t.Fatalf("keys.LoadOrCreate after commit: %v", err)
	}
	if loadedAfter.PublicKeys() != nextPub {
		t.Fatal("committed identity did not match rotated public keys")
	}

	// Include formatted agent diagnostics alongside slog output.
	_, _ = fmt.Fprintf(&agentLogs, "\n%v %+v %#v\n%v %+v %#v\n%v %+v %#v\n",
		oldID, oldID, oldID,
		nextID, nextID, nextID,
		rotateCfg, rotateCfg, rotateCfg,
	)

	// Positive control: confirm the recorded post-TLS stream actually captured
	// the agent-to-controller requests and contains the public keys.
	streamBytes := proxy.Recorded()
	if len(streamBytes) == 0 {
		t.Fatal("recorded post-TLS stream is empty")
	}
	if !bytes.Contains(streamBytes, nextPub.Node[:]) {
		t.Fatal("recorded post-TLS stream does not contain the new node public key")
	}
	if !bytes.Contains(streamBytes, nextPub.Disco[:]) {
		t.Fatal("recorded post-TLS stream does not contain the new disco public key")
	}
	if !bytes.Contains(streamBytes, oldPub.Machine[:]) {
		t.Fatal("recorded post-TLS stream does not contain the machine public key")
	}

	dbBytes, err := os.ReadFile(dbPath) // #nosec G304 -- isolated test DB.
	if err != nil {
		t.Fatalf("read live DB: %v", err)
	}
	walBytes, err := os.ReadFile(dbPath + "-wal") // #nosec G304 -- isolated test WAL.
	if err != nil {
		t.Fatalf("read live WAL: %v", err)
	}
	if len(walBytes) == 0 {
		t.Fatal("expected non-empty WAL file after enroll and rotation")
	}

	secrets := []struct {
		name string
		raw  []byte
	}{
		{name: "machine private key", raw: bytes.Clone(machineRec[8:72])},
		{name: "machine private seed", raw: bytes.Clone(machineRec[8:40])},
		{name: "old node private key", raw: bytes.Clone(oldNodeRec[8:40])},
		{name: "old disco private key", raw: bytes.Clone(oldDiscoRec[8:40])},
		{name: "new node private key", raw: bytes.Clone(stagedRec[8:40])},
		{name: "new disco private key", raw: bytes.Clone(stagedRec[88+8 : 88+40])},
	}

	targets := []struct {
		name string
		data []byte
	}{
		{name: "post-TLS stream to controller", data: streamBytes},
		{name: "live SQLite DB", data: dbBytes},
		{name: "live SQLite WAL", data: walBytes},
		{name: "controller log", data: controllerLogs.Bytes()},
		{name: "agent log", data: agentLogs.Bytes()},
	}

	for _, target := range targets {
		for _, secret := range secrets {
			if enc, found := findEncodedSecret(target.data, secret.raw); found {
				t.Fatalf("AB-21: %s leaked in %s (%s)", secret.name, target.name, enc)
			}
		}
	}
}
