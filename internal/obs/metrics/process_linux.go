//go:build linux

package metrics

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// ADR-221: cap scrape work even when the host permits more descriptors.
const maxProcessFiles = 1 << 20

var errProcessFiles = errors.New("metrics: process file count unavailable")

func registerProcessFiles(r *Registry) (func(), error) {
	for _, d := range []Definition{
		{Name: "zedhub_process_open_files", Help: "Current open file descriptors.", Kind: Gauge},
		{Name: "zedhub_process_max_files", Help: "Soft open file descriptor limit.", Kind: Gauge},
	} {
		if err := r.Register(d); err != nil {
			return nil, err
		}
	}
	return func() {
		if n, err := countProcessFiles("/proc/self/fd", maxProcessFiles); err == nil {
			_ = r.Set("zedhub_process_open_files", nil, float64(n))
		}
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err == nil {
			_ = r.Set("zedhub_process_max_files", nil, float64(limit.Cur))
		}
	}, nil
}

func countProcessFiles(path string, limit int) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, errProcessFiles
	}
	defer func() { _ = f.Close() }()
	count := 0
	for count <= limit {
		entries, err := f.ReadDir(min(256, limit-count+1))
		count += len(entries)
		if count > limit {
			return 0, errProcessFiles
		}
		if errors.Is(err, io.EOF) {
			return uint64(count), nil
		}
		if err != nil {
			return 0, errProcessFiles
		}
	}
	return 0, errProcessFiles
}
