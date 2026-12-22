// Package strictjson rejects JSON that encoding/json would silently repair or
// override. Both ends of the local socket use it before decoding (AB-04, AB-21).
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxDepth is the number of containers that may be open at once; local protocol messages nest at most five levels.
const maxDepth = 32

// ErrInvalid carries no input text, because messages can hold credentials.
var ErrInvalid = errors.New("invalid JSON document")

// Check accepts exactly one JSON value. It refuses invalid UTF-8, unpaired
// surrogates, nesting beyond maxDepth, and object keys that repeat when letter
// case is ignored. It does not know the expected fields or types.
func Check(data []byte) error {
	// encoding/json replaces malformed UTF-8 instead of reporting it.
	if !utf8.Valid(data) {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if !value(dec, 0) {
		return ErrInvalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

func value(dec *json.Decoder, depth int) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	// encoding/json turns unpaired surrogate escapes into RuneError.
	if s, ok := tok.(string); ok {
		return !strings.ContainsRune(s, utf8.RuneError)
	}
	open, ok := tok.(json.Delim)
	if !ok {
		return true
	}
	if depth >= maxDepth {
		return false
	}
	seen := make(map[string]struct{})
	for dec.More() {
		if open == '{' {
			tok, err := dec.Token()
			key, ok := tok.(string)
			if err != nil || !ok || strings.ContainsRune(key, utf8.RuneError) {
				return false
			}
			// Struct decoding matches keys without case, so a differently
			// spelled repeat could still override an earlier field.
			key = fold(key)
			if _, exists := seen[key]; exists {
				return false
			}
			seen[key] = struct{}{}
		}
		if !value(dec, depth+1) {
			return false
		}
	}
	_, err = dec.Token()
	return err == nil
}

func fold(key string) string {
	return strings.Map(func(r rune) rune {
		folded := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			folded = min(folded, next)
		}
		return folded
	}, key)
}
