package adapters_test

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// AB-21: revocation carries a fixed diagnostic, never installed peer data.
func TestAB21_ViewRevocationCause(t *testing.T) {
	_, views, _, _, _ := fixture(t)
	_, lifetime := views.Installed()
	views.Detach()
	if cause := context.Cause(lifetime); cause == nil || cause.Error() != "cause_view_revoked" {
		t.Fatal("view cancellation lost its fixed cause")
	}
}

// AB-21: probe callbacks preserve the installed generation's revocation cause.
func TestAB21_ProbeRevocationCause(t *testing.T) {
	a, views, _, _, _ := fixture(t)
	parent, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ctx, err := a.ProbeContext(parent, netip.MustParseAddr("100.64.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	views.Detach()
	select {
	case <-ctx.Done():
	case <-t.Context().Done():
		t.Fatal("probe cancellation not delivered")
	}
	if cause := context.Cause(ctx); cause == nil || cause.Error() != "cause_view_revoked" {
		t.Fatal("probe lost revocation cause")
	}
}
