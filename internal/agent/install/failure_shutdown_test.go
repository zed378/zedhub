package install

import (
	"context"
	"testing"
)

// ADR-055: unavailable filtering must not prevent owned-link deletion at exit.
func TestAB10_FilterFailureStillAttemptsExitTeardown(t *testing.T) {
	h := &harness{}
	i, _ := setup(t, h)
	h.fail = "close"
	if err := i.Down(context.Background()); err == nil {
		t.Fatal("lost filter failure")
	}
	for _, event := range h.events {
		if event == "teardown" {
			return
		}
	}
	t.Fatal("filter failure prevented owned-link teardown")
}
