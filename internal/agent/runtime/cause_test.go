package runtime

import (
	"context"
	"testing"
)

// AB-21: synchronize through channels before inspecting worker cancellation.
func TestAB21_ManagedDownCause(t *testing.T) {
	causes := make(chan error, 1)
	m := managedForTest(t, t.Context(), prepareFunc(func(context.Context, string, string, []byte) error { return nil }), &fakeInstaller{}, controlSessionFunc(func(ctx context.Context) error {
		<-ctx.Done()
		causes <- context.Cause(ctx)
		return ctx.Err()
	}))
	if err := m.Up(t.Context(), "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Down(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cause := <-causes; cause == nil || cause.Error() != "cause_shutdown" {
		t.Fatal("down cancellation lost its fixed cause")
	}
}
