package overlay_test

import (
	"os"
	"strings"
	"testing"
)

// AB-21/P1-13: S4 failures must not interpolate status, command output or paths.
func TestAB21_S4FailureMessagesAreStatic(t *testing.T) {
	source, err := os.ReadFile("s4.sh")
	if err != nil {
		t.Fatal(err)
	}
	for line, text := range strings.Split(string(source), "\n") {
		_, message, ok := strings.Cut(text, "lab_die ")
		if ok && strings.ContainsAny(message, "$`") {
			t.Errorf("S4 failure at line %d interpolates input", line+1)
		}
	}
}
