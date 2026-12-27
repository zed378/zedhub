package portmap

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"
)

// natpmpAnswer plays a router that grants lease seconds on port 47000.
func natpmpAnswer(q []byte, lease uint32) []byte {
	if len(q) == 2 {
		return []byte{0, 0x80, 0, 0, 0, 0, 0, 9, 8, 8, 4, 4}
	}
	b := []byte{0, 0x81, 0, 0, 0, 0, 0, 9, q[4], q[5], 0xb7, 0x98, 0, 0, 0, 0}
	if binary.BigEndian.Uint32(q[8:]) == 0 {
		b[10], b[11], lease = 0, 0, 0
	}
	binary.BigEndian.PutUint32(b[12:], lease)
	return b
}

func TestNATPMP_ExactRequests(t *testing.T) {
	r := newUDPRouter(t, func(_ int, q []byte) [][]byte { return [][]byte{natpmpAnswer(q, 7200)} })
	c := NewNATPMP(r.port)
	q := testRequest()
	m, err := c.Map(t.Context(), q)
	if err != nil || m.External.String() != "8.8.4.4:47000" || m.Lease != time.Hour {
		t.Fatalf("err = %v", err)
	}
	q.External = m.External
	if _, err := c.Map(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	if err := c.Unmap(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"0000", "00010000ca6cca6c00000e10",
		"0000", "00010000ca6cb79800000e10",
		"00010000ca6c000000000000",
	}
	if got := r.requests(); !slices.Equal(got, want) {
		t.Fatalf("requests %v, want %v", got, want)
	}
}

func TestNATPMP_Results(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		op     byte // request that gets the error
		result byte
		want   error
	}{
		"version":        {0, 1, ErrNotOffered},
		"refused at all": {0, 2, ErrRefused},
		"no network":     {0, 3, ErrRefused},
		"opcode":         {1, 5, ErrNotOffered},
		"not authorized": {1, 2, ErrRefused},
		"no resources":   {1, 4, ErrRefused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newUDPRouter(t, func(_ int, q []byte) [][]byte {
				if q[1] == tc.op { // not by count: a busy host sends a request twice
					return [][]byte{{0, 0x80 | q[1], 0, tc.result, 0, 0, 0, 0}}
				}
				return [][]byte{natpmpAnswer(q, 3600)}
			})
			if _, err := NewNATPMP(r.port).Map(t.Context(), testRequest()); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNATPMP_IgnoresForeignAnswers(t *testing.T) {
	r := newUDPRouter(t, func(_ int, q []byte) [][]byte {
		good := natpmpAnswer(q, 3600)
		edit := func(i int, v byte) []byte { b := slices.Clone(good); b[i] = v; return b }
		out := [][]byte{{}, {0}, good[:len(good)-1], append(slices.Clone(good), 0), make([]byte, 1500), edit(0, 2), edit(1, 1), edit(1, 0x82)}
		if len(q) > 2 {
			zero := edit(10, 0)
			zero[11] = 0
			out = append(out, edit(9, 1), zero)
		}
		return append(out, good)
	})
	m, err := NewNATPMP(r.port).Map(t.Context(), testRequest())
	if err != nil || m.External.String() != "8.8.4.4:47000" || len(r.requests()) != 2 {
		t.Fatalf("err = %v after %d requests", err, len(r.requests()))
	}
}

func TestNATPMP_ShortLeaseIsDeleted(t *testing.T) {
	r := newUDPRouter(t, func(_ int, q []byte) [][]byte { return [][]byte{natpmpAnswer(q, 60)} })
	if _, err := NewNATPMP(r.port).Map(t.Context(), testRequest()); !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if got := r.requests(); len(got) != 3 || got[2] != "00010000ca6c000000000000" {
		t.Fatalf("requests %v, want a deletion at the end", got)
	}
}

func FuzzParseNATPMPAddress(f *testing.F) {
	f.Add(unhex(f, "008000000000000908080404"))
	f.Add(unhex(f, "0080000300000009"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if a, err := natpmpParseAddress(raw); err == nil && (len(raw) != 12 || raw[0] != 0 || raw[1] != 0x80 || !a.Is4()) {
			t.Fatal("accepted an invalid answer")
		}
	})
}

func FuzzParseNATPMPMap(f *testing.F) {
	f.Add(unhex(f, "0081000000000009ca6cb79800000e10"), false)
	f.Add(unhex(f, "0081000000000009ca6c000000000000"), true)
	f.Add(unhex(f, "0081000200000009"), false)
	f.Fuzz(func(t *testing.T, raw []byte, deleting bool) {
		port, _, err := natpmpParseMap(raw, 51820, deleting)
		if err == nil && (len(raw) != 16 || binary.BigEndian.Uint16(raw[8:]) != 51820 || (port == 0 && !deleting)) {
			t.Fatal("accepted an invalid answer")
		}
	})
}

func TestAB04_NATPMPAnswerSizeLimit(t *testing.T) {
	q := testRequest()
	raw := append(natpmpAnswer(natpmpRequest(q, time.Hour), 3600), 0)
	if port, _, err := natpmpParseMap(raw[:natpmpMapLen], q.Port, false); err != nil || port != 47000 {
		t.Fatalf("exact size: port %d, err = %v", port, err)
	}
	if _, _, err := natpmpParseMap(raw, q.Port, false); !errors.Is(err, errNATPMPIgnored) {
		t.Fatalf("one byte more: err = %v", err)
	}
}
