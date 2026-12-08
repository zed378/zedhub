package adapters_test

import (
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/adapters"
)

// AB-12 / ADR-055: an uninitialized authority owner cannot publish a view or
// expose peer authority, even when handed an otherwise valid installation.
func TestAB12_UninitializedViewsRefusePublication(t *testing.T) {
	for _, tc := range []struct {
		name  string
		views *adapters.Views
	}{
		{name: "nil"},
		{name: "zero", views: &adapters.Views{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.views.Publish(installed()); !errors.Is(err, adapters.ErrInvalidView) {
				t.Fatalf("publication error = %v", err)
			}
			if view, lifetime := tc.views.Installed(); lifetime != nil || len(view.Peers) != 0 {
				t.Fatal("uninitialized views disclosed peer authority")
			}
			tc.views.Detach()
		})
	}
}
