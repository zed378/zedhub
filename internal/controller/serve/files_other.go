//go:build !linux

package serve

import "os"

func openTLSFile(path string) (*os.File, error) { return os.Open(path) }
