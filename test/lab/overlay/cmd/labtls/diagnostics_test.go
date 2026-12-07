package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// AB-21: parser and dependency failures must not copy operator inputs to evidence.
func TestAB21_CLIDiagnosticsExcludeCanary(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_U328"
	missing := filepath.Join(t.TempDir(), canary, "missing")
	cert := filepath.Join(t.TempDir(), "cert.pem")
	if err := writeTLS(cert, filepath.Join(t.TempDir(), "key.pem"), "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatal("prepare synthetic CA")
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"unknown_flag", []string{"-" + canary}},
		{"invalid_integer", []string{"-expect-status=" + canary}},
		{"invalid_duration", []string{"-timeout=" + canary}},
		{"output_path", []string{"-mode=pepper", "-out=" + missing}},
		{"ca_path", []string{"-mode=probe", "-ca=" + missing}},
		{"url", []string{"-mode=probe", "-ca=" + cert, "-url=https://" + canary + ".invalid/\x7f"}},
		{"route_hostname", []string{"-mode=probe", "-ca=" + cert, "-url=https://u328-route.invalid/\x7f"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			err := run(context.Background(), tc.args, &out, &diagnostic)
			if err == nil {
				t.Fatal("invalid operation accepted")
			}
			if strings.Contains(out.String()+diagnostic.String()+err.Error(), canary) || strings.Contains(err.Error(), "u328-route.invalid") {
				t.Fatal("CLI diagnostic exposed canary")
			}
			if out.Len() != 0 {
				t.Fatal("failed operation emitted success evidence")
			}
		})
	}
}
