package wg

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

// AB-04/21: accepting the exact diagnostic ceiling must not also accept its
// first extra byte, even when both responses are otherwise well formed.
func TestAB04_AB21_HandshakeUAPIByteBoundary(t *testing.T) {
	for _, size := range []int{64 << 10, (64 << 10) + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			const prefix, suffix = "private_key=", "\nerrno=0\n\n"
			raw := []byte(prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix)
			got, err := parseHandshakeUAPI(raw)
			if size == 64<<10 {
				if err != nil || len(got) != 0 {
					t.Fatalf("exact byte limit rejected: %v", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("one byte over diagnostic limit accepted")
			}
		})
	}
}

// ADR-046/AB-04: distinguish a peer-count refusal from duplicate-key or byte
// refusals by supplying unique peers well below the diagnostic byte ceiling.
func TestAB04_HandshakeUAPIPeerBoundary(t *testing.T) {
	for _, count := range []int{49, 50} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var input strings.Builder
			for n := 1; n <= count; n++ {
				var key [KeySize]byte
				key[0] = byte(n)
				fmt.Fprintf(&input, "public_key=%x\nlast_handshake_time_sec=%d\n", key, n)
			}
			input.WriteString("errno=0\n\n")
			got, err := parseHandshakeUAPI([]byte(input.String()))
			if count == 49 {
				if err != nil || len(got) != 49 {
					t.Fatalf("exact peer limit: count=%d err=%v", len(got), err)
				}
				for n := 1; n <= count; n++ {
					var key [KeySize]byte
					key[0] = byte(n)
					if !got[key].Equal(time.Unix(int64(n), 0)) {
						t.Fatal("handshake missing or assigned to the wrong peer")
					}
				}
			} else if err == nil || got != nil {
				t.Fatal("fiftieth peer accepted")
			}
		})
	}
}

func TestAB21_HandshakeUAPI(t *testing.T) {
	var key [KeySize]byte
	key[0] = 7
	text := "private_key=synthetic-secret\npublic_key=" + hex.EncodeToString(key[:]) + "\npreshared_key=synthetic-secret\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=456\nerrno=0\n\n"
	got, err := parseHandshakeUAPI([]byte(text))
	if err != nil || len(got) != 1 || !got[key].Equal(time.Unix(123, 456)) {
		t.Fatalf("handshake projection failed: %v", err)
	}
	got[key] = time.Time{}
	again, err := parseHandshakeUAPI([]byte(text))
	if err != nil || again[key].IsZero() {
		t.Fatal("result aliases another read")
	}
}

func TestAB21_HandshakeUAPIRejectsMalformed(t *testing.T) {
	key := strings.Repeat("01", KeySize)
	for _, input := range []string{
		strings.Repeat("x", handshakeMaxBytes+1),
		"private_key=synthetic-secret\nerrno=synthetic-secret\n\n",
		"public_key=synthetic-secret\nerrno=0\n\n",
		"last_handshake_time_sec=1\nerrno=0\n\n",
		"public_key=" + key + "\nlast_handshake_time_nsec=1000000000\nerrno=0\n\n",
		"public_key=" + key + "\nlast_handshake_time_sec=-1\nerrno=0\n\n",
		"public_key=" + key + "\npublic_key=" + key + "\nerrno=0\n\n",
		"public_key=" + key + "\nerrno=0\n",
		"errno=0\n\ntrailing=1\n",
	} {
		got, err := parseHandshakeUAPI([]byte(input))
		if err == nil || got != nil || strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("malformed input accepted or disclosed")
		}
	}
}

func TestHandshakeNeverOccurred(t *testing.T) {
	got, err := parseHandshakeUAPI([]byte("public_key=" + strings.Repeat("01", KeySize) + "\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\nerrno=0\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range got {
		if !v.IsZero() {
			t.Fatal("never handshake must be zero time")
		}
	}
}

func FuzzHandshakeUAPI(f *testing.F) {
	f.Add([]byte("errno=0\n\n"))
	f.Add([]byte("public_key=" + strings.Repeat("01", KeySize) + "\nlast_handshake_time_sec=123\nlast_handshake_time_nsec=456\nerrno=0\n\n"))
	f.Add(make([]byte, handshakeMaxBytes+1))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := parseHandshakeUAPI(raw)
		if len(raw) > handshakeMaxBytes && (err == nil || got != nil) {
			t.Fatal("oversized diagnostics accepted")
		}
		if err != nil && got != nil {
			t.Fatal("malformed diagnostics returned partial results")
		}
	})
}

// ADR-099 / AB-21: diagnostic timestamps survive text projection exactly;
// repeated timestamp fields must not silently replace the first value.
func FuzzHandshakeUAPIRoundTrip(f *testing.F) {
	f.Add(uint32(0), uint32(0), byte(1))
	f.Add(uint32(123), uint32(456), byte(7))
	f.Add(^uint32(0), uint32(999999999), byte(255))
	f.Fuzz(func(t *testing.T, sec, nanos uint32, keyByte byte) {
		var key [KeySize]byte
		key[0], key[1] = keyByte, 1
		nsec := nanos % 1000000000
		body := fmt.Sprintf("public_key=%x\nlast_handshake_time_sec=%d\nlast_handshake_time_nsec=%d\n", key, sec, nsec)
		got, err := parseHandshakeUAPI([]byte(body + "errno=0\n\n"))
		want := time.Unix(int64(sec), int64(nsec)).UTC()
		if sec == 0 && nsec == 0 {
			want = time.Time{}
		}
		if err != nil || len(got) != 1 || !got[key].Equal(want) {
			t.Fatal("handshake text round trip changed public metadata")
		}
		if partial, err := parseHandshakeUAPI([]byte(body + "last_handshake_time_sec=0\nerrno=0\n\n")); err == nil || partial != nil {
			t.Fatal("duplicate timestamp did not reject the whole response")
		}
	})
}
