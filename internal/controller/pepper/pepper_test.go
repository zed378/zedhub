package pepper

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretRedaction(t *testing.T) {
	var raw [Size]byte
	copy(raw[:], []byte("SYNTHETIC_SECRET_pepper_01234567"))
	s := FromBytes(raw)

	type wrapper struct {
		p Secret
	}
	w := wrapper{p: s}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("pepper test", "secret", s)

	outputs := []string{
		fmt.Sprintf("%v", s),
		fmt.Sprintf("%#v", s),
		fmt.Sprintf("%s", s),
		fmt.Sprintf("%+v", w),
		fmt.Sprintf("%#v", w),
		buf.String(),
	}
	for _, out := range outputs {
		if strings.Contains(out, "SYNTHETIC_SECRET") || strings.Contains(out, "pepper_01234567") {
			t.Fatalf("secret leaked in formatted output: %q", out)
		}
	}

	got, ok := s.Bytes()
	if !ok || got != raw {
		t.Fatalf("Bytes() mismatch")
	}
}
