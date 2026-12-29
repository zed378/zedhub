//go:build windows

package cli

import (
	"bytes"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func readSecretFile(path string) ([]byte, error) {
	data, err := winfile.ReadOwn(path, maxSecretInput)
	defer clear(data)
	if err != nil {
		return nil, errSecretInput
	}
	return readSecret(bytes.NewReader(data), false)
}
