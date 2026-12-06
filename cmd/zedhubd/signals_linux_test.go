//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestProcessSignalHelper(t *testing.T) {
	if os.Getenv("ZEDHUB_ENTRY_SIGNAL_HELPER") != "1" {
		return
	}
	os.Exit(runWithSignals(nil, os.Stdout, os.Stderr, func(ctx context.Context, _, _ string, _ io.Writer) error {
		if _, err := fmt.Fprintln(os.Stdout, "ready"); err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	}))
}

func TestProcessSignalsCancelBootstrap(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestProcessSignalHelper$")
			cmd.Env = append(os.Environ(), "ZEDHUB_ENTRY_SIGNAL_HELPER=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			// P1-10: every failure path reaps the child; no signal can escape
			// this test's explicitly created process.
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					if err := cmd.Wait(); err == nil {
						t.Error("unfinished signal helper exited successfully")
					}
				}
			}()
			if line, err := bufio.NewReader(io.LimitReader(stdout, 64)).ReadString('\n'); err != nil || line != "ready\n" {
				t.Fatalf("helper readiness = %q, %v", line, err)
			}
			started := time.Now()
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("signal helper exit = %v; stderr = %q", err, stderr.String())
			}
			if time.Since(started) > 10*time.Second || stderr.Len() != 0 {
				t.Fatalf("signal shutdown exceeded ADR-098 budget or wrote stderr: %q", stderr.String())
			}
		})
	}
}
