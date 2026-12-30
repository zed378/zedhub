package resolverfiles

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/dnsconf"
)

func TestRenderAndOwned(t *testing.T) {
	maxDomain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	zones := []string{"zedhub.internal", "corp.example", "100.in-addr.arpa", "0.0.0.0.4.3.2.1.0.0.d.f.ip6.arpa", maxDomain}
	const want = "# managed by zedhubd\nnameserver 127.0.0.1\nport 5553\n"
	for _, zone := range zones {
		name, content, err := Render(zone)
		if err != nil {
			t.Fatalf("Render(%q): %v", zone, err)
		}
		if name != zone {
			t.Fatalf("name = %q, want %q", name, zone)
		}
		if string(content) != want {
			t.Fatalf("content = %q, want %q", content, want)
		}
		if !Owned(content) {
			t.Fatalf("Owned returned false for rendered content")
		}
		content[0] = 'x'
		if Owned(content) {
			t.Fatalf("Owned accepted mutated content")
		}
	}
}

func TestAB17_OwnedExactMatch(t *testing.T) {
	bad := []string{
		"",
		"# managed by zedhubd\nnameserver 127.0.0.1\nport 5553",
		"# managed by zedhubd\nnameserver 127.0.0.1\nport 5553\n\n",
		"# managed by zedhubd\r\nnameserver 127.0.0.1\r\nport 5553\r\n",
		" # managed by zedhubd\nnameserver 127.0.0.1\nport 5553\n",
		"# managed by zedhubd\nnameserver 127.0.0.55\nport 5553\n",
		"# managed by zedhubd\nnameserver 127.0.0.1\nport 53\n",
		"# managed by zedhubd\nport 5553\nnameserver 127.0.0.1\n",
		"# managed by zedhubd\nnameserver 127.0.0.1\nport 5553\nnameserver 9.9.9.9\n",
		"# Managed by zedhubd\nnameserver 127.0.0.1\nport 5553\n",
		"# managed by zedhubd\n",
	}
	for _, s := range bad {
		if Owned([]byte(s)) {
			t.Errorf("Owned(%q) = true, want false", s)
		}
	}
}

func TestAB17_RenderRejectsUnsafeNames(t *testing.T) {
	tooLongLabel := strings.Repeat("a", 64) + ".example"
	tooLongDomain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62)
	bad := []string{
		"",
		".",
		"..",
		"../etc/passwd",
		"a/../b.example",
		"a/b.example",
		`a\b.example`,
		".example",
		"example.",
		"a..b",
		"Zedhub.internal",
		"~zedhub.internal",
		"*.example",
		"10.0.0.1",
		"internal",
		"-a.example",
		"a-.example",
		"a_b.example",
		"a b.example",
		"a\nb.example",
		"a\x00b.example",
		"\xff.example",
		tooLongLabel,
		tooLongDomain,
	}
	for _, zone := range bad {
		if _, _, err := Render(zone); !errors.Is(err, ErrInvalidZone) {
			t.Errorf("Render(%q) = %v, want ErrInvalidZone", zone, err)
		}
	}
	const canary = "canary-zone.example"
	if _, _, err := Render("~" + canary); !errors.Is(err, ErrInvalidZone) || strings.Contains(err.Error(), canary) {
		t.Fatalf("error = %v, want fixed ErrInvalidZone", err)
	}
}

func TestStateCodecRoundTrip(t *testing.T) {
	sum := Hash([]byte(renderedContent))
	for _, tc := range []struct {
		name string
		in   []Entry
		want []Entry
	}{
		{"nil", nil, []Entry{}},
		{"empty", []Entry{}, []Entry{}},
		{"single", []Entry{{Zone: "zedhub.internal", SHA256: sum}}, []Entry{{Zone: "zedhub.internal", SHA256: sum}}},
		{
			"sorted",
			[]Entry{{Zone: "corp.example", SHA256: sum}, {Zone: "a.example", SHA256: sum}},
			[]Entry{{Zone: "a.example", SHA256: sum}, {Zone: "corp.example", SHA256: sum}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := EncodeState(tc.in)
			if err != nil {
				t.Fatalf("EncodeState: %v", err)
			}
			got, err := DecodeState(raw)
			if err != nil {
				t.Fatalf("DecodeState: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	// MaxZones entries at the maximum DNS domain length must fit inside MaxStateBytes.
	full := make([]Entry, MaxZones)
	prefix := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "."
	tail := strings.Repeat("d", 59)
	for i := range full {
		full[i] = Entry{Zone: fmt.Sprintf("%s%02d%s", prefix, i, tail), SHA256: sum}
	}
	raw, err := EncodeState(full)
	if err != nil {
		t.Fatalf("EncodeState(MaxZones): %v", err)
	}
	if len(raw) > MaxStateBytes {
		t.Fatalf("encoded max state = %d bytes, exceeds %d", len(raw), MaxStateBytes)
	}
	got, err := DecodeState(raw)
	if err != nil || !slices.Equal(got, full) {
		t.Fatalf("DecodeState(MaxZones): err=%v len=%d", err, len(got))
	}
}

func TestAB17_StateCodecRejectsInvalid(t *testing.T) {
	sum := Hash([]byte(renderedContent))
	entry := fmt.Sprintf(`{"zone":"zedhub.internal","sha256":"%s"}`, sum)
	overZones := make([]Entry, MaxZones+1)
	for i := range overZones {
		overZones[i] = Entry{Zone: fmt.Sprintf("z%02d.example", i), SHA256: sum}
	}
	overJSON, err := json.Marshal(stateFile{Version: stateVersion, Zones: overZones})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncodeState(overZones); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("EncodeState(MaxZones+1) = %v, want ErrInvalidState", err)
	}
	if _, err := EncodeState([]Entry{{Zone: "a.example", SHA256: sum}, {Zone: "a.example", SHA256: sum}}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("EncodeState duplicate = %v, want ErrInvalidState", err)
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"space_after", []byte(`{"version":1,"zones":[]} `)},
		{"unsorted", []byte(fmt.Sprintf(`{"version":1,"zones":[{"zone":"b.example","sha256":"%s"},{"zone":"a.example","sha256":"%s"}]}`, sum, sum))},
		{"oversized", bytes.Repeat([]byte(" "), MaxStateBytes+1)},
		{"invalid_utf8", []byte{0xff}},
		{"array_root", []byte(`[]`)},
		{"missing_version", []byte(`{"zones":[]}`)},
		{"version_0", []byte(`{"version":0,"zones":[]}`)},
		{"version_2", []byte(`{"version":2,"zones":[]}`)},
		{"version_string", []byte(`{"version":"1","zones":[]}`)},
		{"version_float", []byte(`{"version":1.0,"zones":[]}`)},
		{"version_exp", []byte(`{"version":1e0,"zones":[]}`)},
		{"version_null", []byte(`{"version":null,"zones":[]}`)},
		{"missing_zones", []byte(`{"version":1}`)},
		{"zones_null", []byte(`{"version":1,"zones":null}`)},
		{"zone_elem_null", []byte(`{"version":1,"zones":[null]}`)},
		{"unknown_top_field", []byte(`{"version":1,"zones":[],"extra":1}`)},
		{"dup_top_field", []byte(`{"version":1,"version":1,"zones":[]}`)},
		{"unknown_entry_field", []byte(fmt.Sprintf(`{"version":1,"zones":[{"zone":"a.example","sha256":"%s","extra":1}]}`, sum))},
		{"dup_entry_field", []byte(fmt.Sprintf(`{"version":1,"zones":[{"zone":"a.example","zone":"b.example","sha256":"%s"}]}`, sum))},
		{"missing_zone", []byte(fmt.Sprintf(`{"version":1,"zones":[{"sha256":"%s"}]}`, sum))},
		{"missing_sha256", []byte(`{"version":1,"zones":[{"zone":"a.example"}]}`)},
		{"wrong_case_key", []byte(fmt.Sprintf(`{"version":1,"zones":[{"Zone":"a.example","sha256":"%s"}]}`, sum))},
		{"trailing_object", []byte(`{"version":1,"zones":[]}{}`)},
		{"trailing_bool", []byte(`{"version":1,"zones":[]} true`)},
		{"trailing_garbage", []byte(`{"version":1,"zones":[]} x`)},
		{"unpaired_surrogate", []byte(fmt.Sprintf(`{"version":1,"zones":[{"zone":"\ud800.example","sha256":"%s"}]}`, sum))},
		{"bad_zone", []byte(fmt.Sprintf(`{"version":1,"zones":[{"zone":"../evil","sha256":"%s"}]}`, sum))},
		{"upper_zone", []byte(fmt.Sprintf(`{"version":1,"zones":[{"zone":"A.example","sha256":"%s"}]}`, sum))},
		{"empty_sha", []byte(`{"version":1,"zones":[{"zone":"a.example","sha256":""}]}`)},
		{"short_sha", []byte(`{"version":1,"zones":[{"zone":"a.example","sha256":"` + sum[:63] + `"}]}`)},
		{"long_sha", []byte(`{"version":1,"zones":[{"zone":"a.example","sha256":"` + sum + `0"}]}`)},
		{"upper_sha", []byte(`{"version":1,"zones":[{"zone":"a.example","sha256":"` + strings.ToUpper(sum) + `"}]}`)},
		{"non_hex_sha", []byte(`{"version":1,"zones":[{"zone":"a.example","sha256":"` + strings.Repeat("g", 64) + `"}]}`)},
		{"dup_zone", []byte(fmt.Sprintf(`{"version":1,"zones":[%s,%s]}`, entry, entry))},
		{"too_many_zones", overJSON},
		{"truncated", []byte(`{"version":1,"zones":[`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeState(tc.raw); !errors.Is(err, ErrInvalidState) {
				t.Fatalf("DecodeState = %v, want ErrInvalidState", err)
			}
		})
	}
	const canary = "CANARY_SECRET_STATE"
	if _, err := DecodeState([]byte(canary)); !errors.Is(err, ErrInvalidState) || strings.Contains(err.Error(), canary) {
		t.Fatalf("error = %v, want fixed ErrInvalidState", err)
	}
}

func TestAB17_PlanPreservesForeignAndModifiedFiles(t *testing.T) {
	ours := []byte(renderedContent)
	ourHash := Hash(ours)
	otherHash := Hash([]byte("other"))
	foreign := []byte("nameserver 10.0.0.1\n")
	older := []byte("other")

	want := []string{
		"create.example",
		"keep.example",
		"unrecorded-ours.example",
		"foreign-want.example",
		"empty-want.example",
		"hash-mismatch-want.example",
		"older-want.example",
	}
	recorded := []Entry{
		{Zone: "keep.example", SHA256: ourHash},
		{Zone: "hash-mismatch-want.example", SHA256: otherHash},
		{Zone: "delete.example", SHA256: ourHash},
		{Zone: "modified-old.example", SHA256: ourHash},
		{Zone: "hash-mismatch-old.example", SHA256: otherHash},
		{Zone: "already-gone.example", SHA256: ourHash},
		{Zone: "older-want.example", SHA256: otherHash},
		{Zone: "older-old.example", SHA256: otherHash},
	}
	present := map[string][]byte{
		"keep.example":               ours,
		"unrecorded-ours.example":    ours,
		"foreign-want.example":       foreign,
		"empty-want.example":         nil,
		"hash-mismatch-want.example": ours,
		"delete.example":             ours,
		"modified-old.example":       foreign,
		"hash-mismatch-old.example":  ours,
		"unrelated.example":          foreign,
		"older-want.example":         older,
		"older-old.example":          older,
	}

	got, err := Plan(want, recorded, present)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if !slices.Equal(got.Write, []string{"create.example", "older-want.example"}) {
		t.Fatalf("Write = %v", got.Write)
	}
	if !slices.Equal(got.Delete, []string{"delete.example", "hash-mismatch-old.example", "older-old.example"}) {
		t.Fatalf("Delete = %v", got.Delete)
	}
	wantConflicts := []string{
		"empty-want.example",
		"foreign-want.example",
		"modified-old.example",
	}
	if !slices.Equal(got.Conflicts, wantConflicts) {
		t.Fatalf("Conflicts = %v, want %v", got.Conflicts, wantConflicts)
	}

	// Bad inputs fail without a partial plan.
	if _, err := Plan([]string{"../evil"}, nil, nil); !errors.Is(err, ErrInvalidZone) {
		t.Fatalf("Plan bad want = %v, want ErrInvalidZone", err)
	}
	if _, err := Plan(nil, []Entry{{Zone: "a.example", SHA256: "bad"}}, nil); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Plan bad recorded = %v, want ErrInvalidState", err)
	}
	if _, err := Plan(nil, []Entry{{Zone: "a.example", SHA256: ourHash}, {Zone: "a.example", SHA256: ourHash}}, nil); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Plan dup recorded = %v, want ErrInvalidState", err)
	}
	tooMany := make([]string, MaxZones+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("z%02d.example", i)
	}
	if _, err := Plan(tooMany, nil, nil); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Plan too many want = %v, want ErrInvalidState", err)
	}
}

func FuzzDecodeState(f *testing.F) {
	sum := Hash([]byte(renderedContent))
	f.Add([]byte{})
	f.Add([]byte(`{"version":1,"zones":[]}`))
	f.Add([]byte(fmt.Sprintf(`{"version":1,"zones":[{"zone":"zedhub.internal","sha256":"%s"}]}`, sum)))
	f.Add([]byte(`{"version":1,"zones":[],"extra":true}`))
	f.Add([]byte(`{"version":1,"zones":[]} trailing`))
	f.Add([]byte(`{"version":2,"zones":[]}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := DecodeState(data)
		if err != nil {
			return
		}
		if len(data) > MaxStateBytes || !utf8.Valid(data) || len(entries) > MaxZones {
			t.Fatalf("accepted invalid bounds: len=%d utf8=%v zones=%d", len(data), utf8.Valid(data), len(entries))
		}
		sorted := slices.Clone(entries)
		slices.SortFunc(sorted, func(a, b Entry) int { return strings.Compare(a.Zone, b.Zone) })
		encoded, err := EncodeState(entries)
		if err != nil {
			t.Fatalf("EncodeState failed on decoded entries: %v", err)
		}
		roundTrip, err := DecodeState(encoded)
		if err != nil || !slices.Equal(roundTrip, sorted) {
			t.Fatalf("round-trip mismatch: err=%v got=%v want=%v", err, roundTrip, sorted)
		}
	})
}

func FuzzRender(f *testing.F) {
	for _, seed := range []string{
		"",
		"zedhub.internal",
		"100.in-addr.arpa",
		"../etc/passwd",
		".leading",
		"a..b",
		"A.example",
		"a/b",
		`a\b`,
		"10.0.0.1",
		"example.",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, zone string) {
		name, content, err := Render(zone)
		if err != nil {
			return
		}
		if name != zone || len(name) == 0 || len(name) > dnsconf.MaxDomainBytes {
			t.Fatalf("invalid rendered name %q for %q", name, zone)
		}
		if strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
			t.Fatalf("unsafe rendered name %q", name)
		}
		if !Owned(content) || !strings.HasPrefix(string(content), marker+"\n") {
			t.Fatalf("rendered content failed ownership check: %q", content)
		}
		if Owned(append(slices.Clone(content), '\n')) {
			t.Fatalf("Owned accepted extra trailing newline")
		}
	})
}
