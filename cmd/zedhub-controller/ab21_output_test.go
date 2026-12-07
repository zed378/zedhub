package main

import (
	"bytes"
	"strings"
	"testing"
)

// AB-21: the command boundary must discard flag-parser text and configuration
// values, even when a credential was misplaced in a flag name or route hostname.
func TestAB21_ControllerServeOutputExcludesUntrustedArguments(t *testing.T) {
	const canary = "synthetic-controller-secret-canary"
	base := []string{"serve", "--controller-id=controller.test", "--pepper-file=pepper", "--tls-cert=cert", "--tls-key=key"}
	for _, tt := range []struct {
		name string
		args []string
		code int
	}{
		{"flag name", []string{"serve", "--" + canary}, 2},
		{"boolean value", append(append([]string{}, base...), "--origin-mtls="+canary), 2},
		{"controller identity", append(append([]string{}, base...), "--controller-id="+canary+"\nforged"), 2},
		{"source attribution", append(append([]string{}, base...), "--source-attribution="+canary), 2},
		{"origin route", append(append([]string{}, base...), "--origin-mtls", "--origin-client-ca="+canary, "--mandatory-tunnel", "--allowed-tunnel-cidr="+canary+".invalid/32"), 2},
		{"positional argument", append(append([]string{}, base...), canary), 2},
		{"missing configuration", []string{"serve", "--tls-key=" + canary}, 2},
		{"help with unused credential", []string{"serve", "--help", canary}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(tt.args, &stdout, &stderr); got != tt.code {
				t.Fatalf("exit code = %d, want %d", got, tt.code)
			}
			if strings.Contains(stdout.String(), canary) || strings.Contains(stderr.String(), canary) || strings.Contains(stderr.String(), "forged") {
				t.Fatal("command output exposed untrusted argument data")
			}
			if tt.code == 2 && (stdout.Len() != 0 || !strings.Contains(stderr.String(), "event=start outcome=failure reason=failure")) {
				t.Fatal("invalid configuration must emit only sanitized failure diagnostics")
			}
			if tt.code == 0 && (stderr.Len() != 0 || !strings.Contains(stdout.String(), "Usage:")) {
				t.Fatal("help must produce usage without failure diagnostics")
			}
		})
	}
}
