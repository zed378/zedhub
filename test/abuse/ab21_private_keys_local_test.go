//go:build linux

package abuse

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
)

type wireRecorder struct {
	mu  sync.Mutex
	raw bytes.Buffer
}

func (r *wireRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.raw.Write(p)
}

func (r *wireRecorder) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.raw.Bytes())
}

// recordWire ends TLS with the certificate of the test controller, so that it
// sees what an agent sends to a controller in the clear.
func (h *joinE2EHarness) recordWire(rec *wireRecorder) string {
	h.t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{h.pki.serverCert}, NextProtos: []string{"h2"},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	var wg sync.WaitGroup
	h.t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := tls.Dial("tcp", strings.TrimPrefix(h.origin, "https://"), &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: h.pki.caPool, NextProtos: []string{"h2"},
			})
			if err != nil {
				_ = in.Close()
				continue
			}
			pipe := func(dst, src net.Conn) {
				_, _ = io.Copy(io.MultiWriter(dst, rec), src)
				_ = dst.Close()
				_ = src.Close()
			}
			wg.Go(func() { pipe(out, in) })
			wg.Go(func() { pipe(in, out) })
		}
	})
	return "https://" + ln.Addr().String()
}

// Hard rule 1: an enrollment shows the controller public keys only.
func TestAB21_PrivateKeysStayOnTheNode(t *testing.T) {
	h := newJoinE2EHarness(t)
	ctx := context.Background()
	netID := h.createNetwork("private-keys", "10.132.0.0/16", false)
	_, key := h.issuePreAuthKey(netID)
	var rec wireRecorder
	url := h.recordWire(&rec)

	dir := filepath.Join(t.TempDir(), "agent-keys")
	id, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal("create synthetic identity")
	}
	ids, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "agent-state"))
	if err != nil {
		t.Fatal(err)
	}
	prep, err := enrollflow.New(enrollflow.Config{
		ControllerURL: url, ControllerID: joinE2EControllerID, RootCAs: h.pki.caPool,
		Identity: id, IdentityStore: ids, ProtectedRecord: &joinStubProtectedRecord{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := prep.PrepareUp(ctx, url, netID.String(), []byte(key.WireValue())); err != nil {
		t.Fatalf("enroll through the recorder: %v", err)
	}
	h.stop()

	places := map[string][]byte{"wire": rec.bytes(), "controller log": h.logs.Bytes()}
	var db []byte
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(h.dbPath + suffix)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		db = append(db, raw...)
	}
	places["database"] = db

	// The public keys prove that the scan would find a key.
	public := id.PublicKeys()
	for _, place := range []string{"wire", "database"} {
		if !bytes.Contains(places[place], public.Machine[:]) || !bytes.Contains(places[place], public.Node[:]) {
			t.Fatalf("no public key found in %s", place)
		}
	}
	for _, private := range readSyntheticPrivateMaterial(t, dir) {
		for place, data := range places {
			for _, form := range [][]byte{private, []byte(hex.EncodeToString(private)),
				[]byte(base64.RawStdEncoding.EncodeToString(private)), []byte(base64.RawURLEncoding.EncodeToString(private))} {
				if bytes.Contains(data, form) {
					t.Fatalf("a private key is in the %s", place)
				}
			}
		}
	}
}
