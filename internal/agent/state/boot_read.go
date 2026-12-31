package state

import (
	"errors"
	"io"
	"os"
)

// maxBootIDBytes matches hostdns's bound for /proc/sys/kernel/random/boot_id.
const maxBootIDBytes = 128

func readBootIDFile(path string) ([16]byte, error) {
	// procfs virtual files report size 0 on stat, so bound with LimitReader only.
	f, err := os.Open(path) // #nosec G304 -- fixed /proc/sys/kernel/random/boot_id in production
	if err != nil {
		return [16]byte{}, errors.New("read linux boot_id")
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBootIDBytes+1))
	if err != nil || len(raw) > maxBootIDBytes {
		return [16]byte{}, errors.New("read linux boot_id")
	}
	return ParseBootID(string(raw))
}
