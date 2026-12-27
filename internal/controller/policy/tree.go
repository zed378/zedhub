package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// fieldNames are the only member names that may appear in an error pointer. Any
// other name comes from the caller and is never repeated (AB-21).
var fieldNames = []string{
	"version", "groups", "allow", "tests", "name", "users", "sources", "destinations", "protocol", "destinationPorts",
	"from", "to", "source", "destination", "destinationPort", "expect",
}

// tree is a JSON value with its place in the document. Decoding into structs
// would accept repeated and differently spelled names.
type tree struct {
	kind    rune   // one of { [ s n and l for true, false and null
	text    string // the string, or the number as written
	pointer string
	offset  int
	end     int // the closing brace or bracket
	members []member
	items   []*tree
}

type member struct {
	name   string
	offset int
	value  *tree
}

type treeReader struct {
	data []byte
	dec  *json.Decoder
}

func readTree(data []byte) (*tree, error) {
	if !utf8.Valid(data) {
		at := 0
		for {
			r, n := utf8.DecodeRune(data[at:])
			if r == utf8.RuneError && n <= 1 {
				return nil, issue(CodeInvalidJSON, "", at)
			}
			at += n
		}
	}
	var whole json.RawMessage
	if err := json.Unmarshal(data, &whole); err != nil {
		at := len(data)
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			at = min(max(int(syntax.Offset)-1, 0), len(data))
		}
		return nil, issue(CodeInvalidJSON, "", at)
	}
	r := &treeReader{data: data, dec: json.NewDecoder(bytes.NewReader(data))}
	r.dec.UseNumber()
	return r.value("", true, 1)
}

// next is the offset where the next token starts.
func (r *treeReader) next() int {
	i := int(r.dec.InputOffset())
	for i < len(r.data) && strings.IndexByte(" \t\r\n,:", r.data[i]) >= 0 {
		i++
	}
	return i
}

// value reads one value. Below an unknown name the pointer stays at the last
// known parent.
func (r *treeReader) value(pointer string, known bool, depth int) (*tree, error) {
	t := &tree{pointer: pointer, offset: r.next()}
	tok, err := r.dec.Token()
	if err != nil {
		return nil, issue(CodeInvalidJSON, pointer, t.offset)
	}
	switch v := tok.(type) {
	case string:
		t.kind, t.text = 's', v
		return t, checkText(v, t)
	case json.Number:
		t.kind, t.text = 'n', v.String()
		return t, nil
	case json.Delim:
		t.kind = rune(v)
	default:
		t.kind = 'l'
		return t, nil
	}
	if depth > maxDepth {
		return nil, issue(CodeDepthExceeded, pointer, t.offset)
	}
	seen := map[string]bool{}
	for r.dec.More() {
		if t.kind == '[' {
			at := pointer
			if known {
				at = join(pointer, len(t.items))
			}
			item, err := r.value(at, known, depth+1)
			if err != nil {
				return nil, err
			}
			t.items = append(t.items, item)
			continue
		}
		m := member{offset: r.next()}
		tok, err := r.dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return nil, issue(CodeInvalidJSON, pointer, m.offset)
		}
		if err := checkText(name, &tree{pointer: pointer, offset: m.offset}); err != nil {
			return nil, err
		}
		at := pointer
		named := known && slices.Contains(fieldNames, name)
		if named {
			at += "/" + name
		}
		if seen[name] {
			return nil, issue(CodeDuplicateField, at, m.offset)
		}
		seen[name] = true
		m.name = name
		if m.value, err = r.value(at, named, depth+1); err != nil {
			return nil, err
		}
		t.members = append(t.members, m)
	}
	t.end = r.next()
	if _, err := r.dec.Token(); err != nil {
		return nil, issue(CodeInvalidJSON, pointer, t.end)
	}
	return t, nil
}

func checkText(s string, at *tree) error {
	switch {
	case strings.ContainsRune(s, utf8.RuneError): // Also an unpaired surrogate.
		return issue(CodeInvalidJSON, at.pointer, at.offset)
	case len(s) > maxText:
		return issue(CodeLimitExceeded, at.pointer, at.offset)
	}
	return nil
}

// fields returns the members of an object in the order of names. It refuses
// unknown and missing ones.
func (t *tree) fields(names ...string) ([]*tree, error) {
	if t.kind != '{' {
		return nil, issue(CodeWrongType, t.pointer, t.offset)
	}
	out := make([]*tree, len(names))
	for _, m := range t.members {
		i := slices.Index(names, m.name)
		if i < 0 {
			return nil, issue(CodeUnknownField, t.pointer, m.offset)
		}
		out[i] = m.value
	}
	for i, v := range out {
		if v == nil {
			return nil, issue(CodeMissingField, t.pointer+"/"+names[i], t.end)
		}
	}
	return out, nil
}

// list returns the items of an array with at least low and at most high entries.
func (t *tree) list(low, high int) ([]*tree, error) {
	switch {
	case t.kind != '[':
		return nil, issue(CodeWrongType, t.pointer, t.offset)
	case len(t.items) > high:
		return nil, issue(CodeLimitExceeded, t.items[high].pointer, t.items[high].offset)
	case len(t.items) < low:
		return nil, issue(CodeMissingField, join(t.pointer, 0), t.end)
	}
	return t.items, nil
}

func (t *tree) str() (string, error) {
	if t.kind != 's' {
		return "", issue(CodeWrongType, t.pointer, t.offset)
	}
	return t.text, nil
}
