package portmap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// pcpGrant turns a request into an answer.
func pcpGrant(req []byte, result byte, lease uint32, ext string, port uint16) []byte {
	b := make([]byte, 60)
	copy(b, req)
	b[1] |= 0x80
	b[3] = result
	binary.BigEndian.PutUint32(b[4:], lease)
	clear(b[8:24])
	binary.BigEndian.PutUint16(b[42:], port)
	a := netip.MustParseAddr(ext).As16()
	copy(b[44:], a[:])
	return b
}

func TestPCP_ExactRequests(t *testing.T) {
	r := newUDPRouter(t, func(_ int, req []byte) [][]byte {
		return [][]byte{pcpGrant(req, 0, binary.BigEndian.Uint32(req[4:]), "8.8.4.4", 47000)}
	})
	c := NewPCP(r.port)
	q := testRequest()
	m, err := c.Map(t.Context(), q)
	if err != nil || m.External != netip.MustParseAddrPort("8.8.4.4:47000") || m.Lease != time.Hour {
		t.Fatalf("err = %v", err)
	}
	q.External = m.External
	if _, err := c.Map(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	if err := c.Unmap(t.Context(), q); err != nil {
		t.Fatal(err)
	}
	const (
		client = "00000000000000000000ffff7f000001"
		nonce  = "0102030405060708090a0b0c"
	)
	want := []string{
		"0201000000000e10" + client + nonce + "11000000" + "ca6cca6c" + "00000000000000000000ffff00000000",
		"0201000000000e10" + client + nonce + "11000000" + "ca6cb798" + "00000000000000000000ffff08080404",
		"0201000000000000" + client + nonce + "11000000" + "ca6c0000" + "00000000000000000000ffff00000000",
	}
	if got := r.requests(); !slices.Equal(got, want) {
		t.Fatalf("requests\n%v\nwant\n%v", got, want)
	}
}

func TestPCP_Results(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		answer func(req []byte) []byte
		want   error
	}{
		"nat-pmp router":       {func([]byte) []byte { return []byte{0, 0x81, 0, 1, 0, 0, 0, 0} }, ErrNotOffered},
		"unsupported version":  {func([]byte) []byte { b := make([]byte, 24); b[0], b[1], b[3] = 2, 0x80, 1; return b }, ErrNotOffered},
		"unsupported opcode":   {func(q []byte) []byte { return pcpGrant(q, 4, 0, "0.0.0.0", 0) }, ErrNotOffered},
		"unsupported protocol": {func(q []byte) []byte { return pcpGrant(q, 9, 0, "0.0.0.0", 0) }, ErrNotOffered},
		"not authorized":       {func(q []byte) []byte { return pcpGrant(q, 2, 0, "0.0.0.0", 0) }, ErrRefused},
		"no resources":         {func(q []byte) []byte { return pcpGrant(q, 8, 0, "0.0.0.0", 0) }, ErrRefused},
		"unknown result":       {func(q []byte) []byte { return pcpGrant(q, 200, 0, "0.0.0.0", 0) }, ErrRefused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newUDPRouter(t, func(_ int, q []byte) [][]byte { return [][]byte{tc.answer(q)} })
			if _, err := NewPCP(r.port).Map(t.Context(), testRequest()); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// AB-04, AB-07: junk and answers to other requests do not end the exchange.
func TestPCP_IgnoresForeignAnswers(t *testing.T) {
	r := newUDPRouter(t, func(_ int, q []byte) [][]byte {
		good := pcpGrant(q, 0, 3600, "8.8.4.4", 47000)
		edit := func(i int, v byte) []byte { b := slices.Clone(good); b[i] = v; return b }
		return [][]byte{
			{}, {2}, q, good[:56], good[:24], append(slices.Clone(good), 0), bytes.Repeat([]byte{2}, 1104),
			edit(0, 3), edit(1, 0x82), edit(1, 1), edit(24, 99), edit(36, 6), edit(41, 1),
			pcpGrant(q, 0, 3600, "8.8.8.8", 0), pcpGrant(q, 0, 3600, "2606:4700::1", 5),
			append(edit(24, 98)[:0:0], pcpGrant(append(slices.Clone(q[:24]), make([]byte, 36)...), 2, 0, "0.0.0.0", 0)...),
			append(slices.Clone(good), 1, 0, 0, 0), // an option after the answer
		}
	})
	m, err := NewPCP(r.port).Map(t.Context(), testRequest())
	if err != nil || m.External.String() != "8.8.4.4:47000" {
		t.Fatalf("err = %v", err)
	}
	if n := len(r.requests()); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
}

func TestPCP_LeaseLimits(t *testing.T) {
	for _, tc := range []struct {
		lease    uint32
		want     time.Duration
		requests int
	}{{119, 0, 2}, {120, 2 * time.Minute, 1}, {1 << 31, time.Hour, 1}} {
		r := newUDPRouter(t, func(_ int, q []byte) [][]byte {
			return [][]byte{pcpGrant(q, 0, min(tc.lease, binary.BigEndian.Uint32(q[4:])*(1<<20)), "8.8.4.4", 47000)}
		})
		m, err := NewPCP(r.port).Map(t.Context(), testRequest())
		if m.Lease != tc.want || errors.Is(err, ErrRefused) != (tc.want == 0) {
			t.Fatalf("lease %d: got %v, %v", tc.lease, m.Lease, err)
		}
		got := r.requests()
		if len(got) != tc.requests || (tc.requests == 2 && got[1][8:16] != "00000000") {
			t.Fatalf("lease %d: %d requests, want a deletion after a short lease only", tc.lease, len(got))
		}
	}
}

func FuzzParsePCPAnswer(f *testing.F) {
	q := testRequest()
	req := pcpRequest(q, time.Hour)
	f.Add(pcpGrant(req, 0, 3600, "8.8.4.4", 47000), false)
	f.Add(pcpGrant(req, 2, 0, "0.0.0.0", 0), false)
	f.Add(pcpGrant(req, 0, 0, "0.0.0.0", 0), true)
	f.Add([]byte{0, 0x81, 0, 1, 0, 0, 0, 0}, false)
	f.Fuzz(func(t *testing.T, raw []byte, deleting bool) {
		m, err := pcpParseAnswer(raw, q, deleting)
		if err != nil {
			if m != (Mapping{}) {
				t.Fatal("an error came with a mapping")
			}
			return
		}
		if len(raw) < pcpMapLen || len(raw) > pcpMaxLen || !bytes.Equal(raw[24:36], q.Nonce[:]) || raw[3] != 0 {
			t.Fatal("accepted a foreign answer")
		}
		if !deleting && (!m.External.Addr().Is4() || m.External.Port() == 0) {
			t.Fatal("accepted an unusable address")
		}
	})
}

func TestAB04_PCPAnswerSizeLimit(t *testing.T) {
	q := testRequest()
	grant := pcpGrant(pcpRequest(q, time.Hour), 0, 3600, "8.8.4.4", 47000)
	raw := append(grant, make([]byte, pcpMaxLen+4-len(grant))...)
	if m, err := pcpParseAnswer(raw[:pcpMaxLen], q, false); err != nil || m.External.String() != "8.8.4.4:47000" {
		t.Fatalf("at the limit: err = %v", err)
	}
	if m, err := pcpParseAnswer(raw, q, false); !errors.Is(err, errPCPIgnored) || m != (Mapping{}) {
		t.Fatalf("over the limit: err = %v", err)
	}
}
