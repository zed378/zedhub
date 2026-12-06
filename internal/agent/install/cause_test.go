package install

import (
	"context"
	"testing"
	"time"
)

// AB-21: teardown release identifies its owner without error text from callers.
func TestAB21_ContainmentReleaseCause(t *testing.T) {
	for _, shuttingDown := range []bool{false, true} {
		writer, shutdown, release := WithContainmentBudget(t.Context(), time.Second)
		if shuttingDown {
			_ = shutdown()
		}
		cleanup, stop := containmentContext(writer)
		release()
		cause := context.Cause(cleanup)
		stop()
		if cause == nil || cause.Error() != "cause_installer_teardown" {
			t.Fatal("containment release lost its fixed cause")
		}
	}
}
