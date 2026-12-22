package strictjson

import (
	"strings"
	"testing"
)

func TestAB04_Check(t *testing.T) {
	nested := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	for _, tc := range []struct {
		name, in string
		ok       bool
	}{
		{"object", `{"a":1,"b":[{"a":null},{"a":"x"}],"c":{"a":true}}`, true},
		{"scalar", `"x"`, true},
		{"surrounding space", " {} \n", true},
		{"deepest allowed", nested(maxDepth), true},
		{"value in the deepest container", strings.Repeat("[", maxDepth) + "1" + strings.Repeat("]", maxDepth), true},
		{"too deep", nested(maxDepth + 1), false},
		{"very deep", strings.Repeat("[", 1<<20), false},
		{"empty", "", false},
		{"truncated", `{"a":1`, false},
		{"trailing value", `{} {}`, false},
		{"trailing bracket", `{}]`, false},
		{"repeated key", `{"a":1,"a":2}`, false},
		{"repeated key, other case", `{"state":1,"STATE":2}`, false},
		{"repeated key, Unicode case", `{"k":1,"\u212a":2}`, false},
		{"repeated nested key", `{"a":[{"b":1,"b":1}]}`, false},
		{"invalid UTF-8", "{\"a\":\"\xff\"}", false},
		{"unpaired surrogate", `{"a":"\ud800"}`, false},
		{"unpaired surrogate in key", `{"\udc00":1}`, false},
	} {
		if err := Check([]byte(tc.in)); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want accepted = %t", tc.name, err, tc.ok)
		}
	}
}

func FuzzCheck(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":"\ud83d\ude00"}]}`))
	f.Add([]byte(`{"a":1,"A":2}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := Check(b); err != nil && err != ErrInvalid {
			t.Fatalf("error is not the fixed category: %v", err)
		}
	})
}
