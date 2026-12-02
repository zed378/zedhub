package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantText []string
	}{
		{name: "long version", args: []string{"--version"}, wantText: []string{"zerohub dev"}},
		{name: "single dash version", args: []string{"-version"}, wantText: []string{"zerohub dev"}},
		{name: "help", args: []string{"--help"}, wantText: []string{"Usage of zerohub:", "version"}},
		{name: "no arguments", wantText: []string{"Usage of zerohub:"}},
		{name: "unknown flag", args: []string{"--unknown"}, wantCode: 2, wantText: []string{"flag provided but not defined"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			if got := run(tt.args, &output); got != tt.wantCode {
				t.Fatalf("exit code = %d, want %d; output: %s", got, tt.wantCode, &output)
			}
			for _, want := range tt.wantText {
				if !strings.Contains(output.String(), want) {
					t.Errorf("output %q does not contain %q", output.String(), want)
				}
			}
		})
	}
}
