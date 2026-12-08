package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// P1-12/AB-21: stdin may return its final byte and an error together; the
// credential must be processed without exposing it in failure diagnostics.
type finalByteSecretReader struct {
	data []byte
	err  error
}

func (r *finalByteSecretReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	p[0] = r.data[0]
	r.data = r.data[1:]
	if len(r.data) == 0 {
		return 1, r.err
	}
	return 1, nil
}

func TestAB21ReadSecretAcceptsFinalByteWithEOF(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ending string
	}{
		{"newline", "\n"},
		{"crlf", "\r\n"},
		{"no_newline", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := []byte("zhpa_" + strings.Repeat("A", 43))
			defer clear(key)
			input := append(bytes.Clone(key), tc.ending...)
			defer clear(input)
			result, err := readSecret(&finalByteSecretReader{data: input, err: io.EOF}, true)
			defer clear(result)
			if err != nil || !bytes.Equal(result, key) {
				t.Fatal("complete stdin credential accompanied by EOF was rejected or changed")
			}
		})
	}
}

func TestAB21ReadSecretRejectsFinalNewlineWithReadError(t *testing.T) {
	input := []byte("zhpa_" + strings.Repeat("A", 43) + "\n")
	defer clear(input)
	result, err := readSecret(&finalByteSecretReader{data: input, err: io.ErrUnexpectedEOF}, true)
	defer clear(result)
	if result != nil || !errors.Is(err, errSecretInput) {
		t.Fatal("stdin read failure accompanying the final newline was accepted")
	}
}
