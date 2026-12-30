package state

import "strings"

func parseBootSessionUUID(raw string) ([16]byte, error) {
	// ADR-223: kern.bootsessionuuid may use uppercase; other UUID forms stay refused.
	return ParseBootID(strings.ToLower(raw))
}
