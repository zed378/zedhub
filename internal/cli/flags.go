// Package cli contains shared private CLI helpers for Zedhub binaries.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ErrInvalidFlag indicates a malformed command flag or value without echoing untrusted input (AB-21).
var ErrInvalidFlag = errors.New("invalid command flag or argument")

// ParseFlagsQuietly parses args with fs while discarding flag package stderr output
// so untrusted flag values (such as synthetic secrets in AB-21 tests) are never echoed.
func ParseFlagsQuietly(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return ErrInvalidFlag
	}
	return nil
}

// ParseDuration parses a positive duration string, supporting standard Go durations
// (e.g. "24h") as well as a "<N>d" day suffix (e.g. "180d").
func ParseDuration(raw string) (time.Duration, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return 0, fmt.Errorf("%w: duration is required", ErrInvalidFlag)
	}
	if strings.HasSuffix(raw, "d") {
		daysStr := strings.TrimSuffix(raw, "d")
		days, err := strconv.ParseInt(daysStr, 10, 64)
		if err != nil || days <= 0 || days > 36500 {
			return 0, fmt.Errorf("%w: invalid day duration", ErrInvalidFlag)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%w: invalid duration", ErrInvalidFlag)
	}
	return d, nil
}
