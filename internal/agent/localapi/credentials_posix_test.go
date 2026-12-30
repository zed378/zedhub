//go:build linux || darwin

package localapi

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"runtime"
	"testing"
)

func TestAB20_KernelPeerCredentials(t *testing.T) {
	server, _ := metricsSocketPair(t)
	cred, err := readPeerCredentials(server)
	if err != nil || cred == nil {
		t.Fatal("kernel credentials unavailable")
	}
	if int(cred.uid) != os.Geteuid() || int(cred.gid) != os.Getegid() {
		t.Fatal("kernel credentials differ from socket creator")
	}
	if cred.kernelGroups != (runtime.GOOS == "darwin") || len(cred.groups) < 1 || len(cred.groups) > 16 {
		t.Fatal("unexpected kernel group scope")
	}
}

func TestAB20_CredentialReadFailureDeniesRootAndOperator(t *testing.T) {
	server, _ := metricsSocketPair(t)
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	s, err := NewServer(Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, HandlerFunc(func(context.Context, Request) (Response, error) {
		t.Error("uncredentialed caller reached the handler")
		return Response{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []uint32{0, 42} {
		s.groupGID = group
		logs.Reset()
		if s.authorized(server) {
			t.Fatal("failed credential read admitted a caller")
		}
		if !bytes.Contains(logs.Bytes(), []byte("DET-09")) {
			t.Fatal("credential refusal was not logged")
		}
	}
}
