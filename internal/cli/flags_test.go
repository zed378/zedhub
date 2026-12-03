package cli

import (
	"flag"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	d, err := ParseDuration("180d")
	if err != nil || d != 180*24*time.Hour {
		t.Fatalf("ParseDuration(180d) = %v, %v", d, err)
	}
	d2, err := ParseDuration("12h")
	if err != nil || d2 != 12*time.Hour {
		t.Fatalf("ParseDuration(12h) = %v, %v", d2, err)
	}
	for _, bad := range []string{"", "0d", "-5d", "0s", "-1h", "9999999d", "abc"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Fatalf("ParseDuration(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestParseFlagsQuietly_RedactsFlagValues(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var n int
	fs.IntVar(&n, "limit", 10, "")
	err := ParseFlagsQuietly(fs, []string{"--limit", "SYNTHETIC_SECRET_flag"})
	if err == nil {
		t.Fatal("expected flag parse error")
	}
	if err.Error() != ErrInvalidFlag.Error() {
		t.Fatalf("unexpected error text: %q", err.Error())
	}
}
