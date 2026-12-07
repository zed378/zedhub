package preauthkey

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// AB-01/AB-21: an incomplete entropy read must never yield an issuable key
// or disclose a dependency's diagnostic text.
func TestAB01_AB21_GenerationRejectsIncompleteEntropy(t *testing.T) {
	for _, size := range []int{0, 1, 31} {
		key, err := generate(bytes.NewReader(bytes.Repeat([]byte{'A'}, size)))
		if !errors.Is(err, ErrGeneration) || key.WireValue() != "" {
			t.Fatalf("entropy bytes=%d: incomplete read produced a key or wrong error", size)
		}
	}
	key, err := generate(io.MultiReader(strings.NewReader("partial"), entropyFailure{}))
	if !errors.Is(err, ErrGeneration) || key.WireValue() != "" || strings.Contains(err.Error(), "synthetic-entropy-secret") {
		t.Fatal("entropy failure yielded a key or exposed dependency data")
	}
	key, err = generate(bytes.NewReader(bytes.Repeat([]byte{'A'}, 32)))
	if err != nil || len(key.WireValue()) != 48 {
		t.Fatal("complete entropy control failed")
	}
}

type entropyFailure struct{}

func (entropyFailure) Read([]byte) (int, error) {
	return 0, errors.New("synthetic-entropy-secret")
}
