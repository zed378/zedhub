package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// AB-21: refused flags and packet inputs must not enter retained diagnostics.
func TestAB21_CLIDiagnosticsExcludeCanary(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_U328"
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"unknown_flag", []string{"-" + canary}},
		{"invalid_duration", []string{"-duration=" + canary}},
		{"invalid_source", []string{"-mode=send-tun", "-src=" + canary, "-dst=100.64.10.3", "-kind=echo-req"}},
		{"invalid_destination", []string{"-mode=send-tun", "-src=100.64.10.2", "-dst=" + canary, "-kind=echo-req"}},
		{"invalid_kind", []string{"-mode=send-tun", "-src=100.64.10.2", "-dst=100.64.10.3", "-kind=" + canary}},
		{"invalid_spoof_source", []string{"-mode=observe", "-spoof-srcs=" + canary}},
		{"invalid_fault_mode", []string{"-mode=fault-controller", "-fault-mode=" + canary, "-listen=127.0.0.1:443", "-controller-id=c", "-db=d", "-pepper-file=p", "-tls-cert=c", "-tls-key=k", "-trigger-file=t"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			err := run(context.Background(), tc.args, &out, &diagnostic)
			if err == nil {
				t.Fatal("invalid operation accepted")
			}
			if strings.Contains(out.String()+diagnostic.String()+err.Error(), canary) {
				t.Fatal("CLI diagnostic exposed canary")
			}
			if out.Len() != 0 {
				t.Fatal("failed operation emitted success evidence")
			}
		})
	}
}
