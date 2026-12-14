package preauthkey

import (
	"bytes"
	"io"
	"syscall"
	"testing"
	"testing/iotest"
)

func TestGenerateInterruptedAfterPartialEntropy(t *testing.T) {
	for _, failure := range []error{io.EOF, syscall.EINTR, syscall.EACCES} {
		source := io.MultiReader(bytes.NewReader(make([]byte, keySize-1)), iotest.ErrReader(failure))
		key, err := generate(source)
		if err != ErrGeneration || key.WireValue() != "" {
			t.Fatalf("partial entropy followed by %v must return ErrGeneration and no key", failure)
		}
	}
}
