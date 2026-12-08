package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// AB-21: retain the buffers supplied to a failing reader to detect credentials
// left in abandoned allocations when bounded input grows.
type retainingSecretReader struct {
	data    []byte
	err     error
	buffers [][]byte
}

func (r *retainingSecretReader) Read(p []byte) (int, error) {
	r.buffers = append(r.buffers, p)
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestAB21ReadSecretClearsAllReadBuffersOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		err  error
	}{
		{"oversized", maxSecretInput + 1, io.EOF},
		{"read_error", 700, errors.New("synthetic read failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &retainingSecretReader{data: bytes.Repeat([]byte{'A'}, tc.size), err: tc.err}
			key, err := readSecret(r, false)
			if key != nil || !errors.Is(err, errSecretInput) {
				t.Fatal("failed secret read did not return a fixed refusal")
			}
			for _, buffer := range r.buffers {
				for _, b := range buffer {
					if b != 0 {
						t.Fatal("failed secret read retained credential bytes in a read buffer")
					}
				}
			}
		})
	}
}

func TestAB21ReadSecretClearsReadBuffersWithoutClearingResult(t *testing.T) {
	for _, oneLine := range []bool{false, true} {
		key := []byte("zhpa_" + strings.Repeat("A", 43))
		r := &retainingSecretReader{data: append(bytes.Clone(key), '\n'), err: io.EOF}
		result, err := readSecret(r, oneLine)
		if err != nil || !bytes.Equal(result, key) {
			t.Fatal("secret read changed the credential")
		}
		clear(result)
		clear(key)
		for _, buffer := range r.buffers {
			for _, b := range buffer {
				if b != 0 {
					t.Fatal("successful secret read retained credential bytes in a read buffer")
				}
			}
		}
	}
}

func TestAB21ReadSecretRejectsExplicitUnexpectedEOF(t *testing.T) {
	r := &retainingSecretReader{data: []byte("zhpa_" + strings.Repeat("A", 43)), err: io.ErrUnexpectedEOF}
	result, err := readSecret(r, false)
	defer clear(result)
	if result != nil || !errors.Is(err, errSecretInput) {
		t.Fatal("incomplete secret input was accepted")
	}
}
