package main

import (
	"strings"
	"testing"
)

// AB-04, P1-13: whitespace must not bypass the byte budget before CSV splitting.
func TestAB04_AddrListByteAndEntryLimits(t *testing.T) {
	for _, csv := range []string{strings.Repeat(" ", 4097), "100.64.0.2" + strings.Repeat(" ", 4096)} {
		if _, err := parseAddrList(csv); err == nil {
			t.Error("oversized address list accepted")
		}
	}
	if _, err := parseAddrList(strings.Repeat("100.64.0.2,", 32) + "100.64.0.2"); err == nil {
		t.Error("33 addresses accepted")
	}
	for _, csv := range []string{strings.Repeat(" ", 4096), strings.Repeat("100.64.0.2,", 31) + "100.64.0.2"} {
		if _, err := parseAddrList(csv); err != nil {
			t.Errorf("bounded address list rejected: %v", err)
		}
	}
}
