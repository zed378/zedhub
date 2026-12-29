package state

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const exitNode = "33333333-3333-4333-8333-333333333333"

func TestExitChoiceCodec(t *testing.T) {
	for _, want := range []ExitChoice{
		{NodeID: exitNode},
		{NodeID: exitNode, AllowLAN: true, Revoked: true, Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}},
	} {
		data, err := encodeExit(want)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := decodeExit(data); err != nil || !reflect.DeepEqual(*got, want) {
			t.Fatalf("decoded %+v, %v", got, err)
		}
	}
	if _, err := encodeExit(ExitChoice{NodeID: "exit"}); err == nil {
		t.Error("invalid node ID encoded")
	}
}

// AB-19: a damaged choice must never read as no choice.
func TestAB19_ExitChoiceCorrupt(t *testing.T) {
	valid := `{"version":1,"node":"` + exitNode + `","allowLAN":false,"resolvers":null,"revoked":false}`
	if _, err := decodeExit([]byte(valid)); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"empty": "", "null": "null", "object": "{}", "truncated": valid[:20], "trailing": valid + "{}",
		"version":   strings.Replace(valid, `:1,`, `:2,`, 1),
		"node":      strings.Replace(valid, "33333333-", "3333333-", 1),
		"unknown":   strings.Replace(valid, `"revoked"`, `"x":1,"revoked"`, 1),
		"duplicate": strings.Replace(valid, `"revoked"`, `"node":"`+exitNode+`","revoked"`, 1),
		"zone":      strings.Replace(valid, "null", `["fe80::1%eth0"]`, 1),
		"many":      strings.Replace(valid, "null", `["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4"]`, 1),
		"large":     valid + strings.Repeat(" ", maxExitBytes),
	} {
		if got, err := decodeExit([]byte(data)); got != nil || !errors.Is(err, ErrExitCorrupt) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func FuzzDecodeExit(f *testing.F) {
	f.Add([]byte(`{"version":1,"node":"` + exitNode + `","allowLAN":true,"resolvers":["192.0.2.53"],"revoked":false}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := decodeExit(data)
		if err != nil {
			return
		}
		again, err := encodeExit(*c)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := decodeExit(again); err != nil || !reflect.DeepEqual(back, c) && len(c.Resolvers) != 0 {
			t.Fatalf("round trip: %+v, %v", back, err)
		}
	})
}
