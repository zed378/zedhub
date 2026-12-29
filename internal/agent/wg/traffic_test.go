package wg

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
)

// AB-04/AB-21: accept the exact UAPI ceiling and reject the first extra byte.
func TestAB04_AB21_TrafficUAPIByteBoundary(t *testing.T) {
	for _, size := range []int{trafficMaxBytes, trafficMaxBytes + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			const prefix, suffix = "private_key=", "\nerrno=0\n\n"
			raw := []byte(prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix)
			got, err := parseTrafficUAPI(raw)
			if size == trafficMaxBytes {
				if err != nil || len(got) != 0 {
					t.Fatalf("exact byte limit rejected: got=%v err=%v", got, err)
				}
			} else if !errors.Is(err, errTrafficRead) || got != nil {
				t.Fatalf("one byte over limit: got=%v err=%v", got, err)
			}
		})
	}
}

// ADR-046/AB-04: distinguish the peer-count ceiling from duplicate-key or size errors.
func TestAB04_TrafficUAPIPeerBoundary(t *testing.T) {
	limit := controlproto.MaxPeersPerView
	for _, count := range []int{limit, limit + 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var input strings.Builder
			for n := 1; n <= count; n++ {
				var key [KeySize]byte
				key[0] = byte(n)
				fmt.Fprintf(&input, "public_key=%x\nrx_bytes=%d\ntx_bytes=%d\n", key, n*10, n*20)
			}
			input.WriteString("errno=0\n\n")
			got, err := parseTrafficUAPI([]byte(input.String()))
			if count == limit {
				if err != nil || len(got) != limit {
					t.Fatalf("exact peer limit: count=%d err=%v", len(got), err)
				}
				for n := 1; n <= count; n++ {
					var key [KeySize]byte
					key[0] = byte(n)
					want := PeerTraffic{Received: uint64(n * 10), Sent: uint64(n * 20)}
					if got[key] != want {
						t.Fatalf("peer %d counters = %+v, want %+v", n, got[key], want)
					}
				}
			} else if !errors.Is(err, errTooManyTrafficPeers) || got != nil {
				t.Fatalf("peer over limit: got=%v err=%v", got, err)
			}
		})
	}
}

func TestAB21_TrafficUAPIProjection(t *testing.T) {
	var keyA, keyB [KeySize]byte
	keyA[0], keyB[0] = 7, 9
	text := "private_key=synthetic-secret\n" +
		"public_key=" + hex.EncodeToString(keyA[:]) + "\n" +
		"preshared_key=synthetic-secret\n" +
		"rx_bytes=123\n" +
		"tx_bytes=456\n" +
		"public_key=" + hex.EncodeToString(keyB[:]) + "\n" +
		"errno=0\n\n"
	got, err := parseTrafficUAPI([]byte(text))
	if err != nil || len(got) != 2 {
		t.Fatalf("traffic projection failed: len=%d err=%v", len(got), err)
	}
	if got[keyA] != (PeerTraffic{Received: 123, Sent: 456}) {
		t.Fatalf("peer A counters = %+v", got[keyA])
	}
	if got[keyB] != (PeerTraffic{Received: 0, Sent: 0}) {
		t.Fatalf("peer B counters = %+v", got[keyB])
	}
	got[keyA] = PeerTraffic{}
	again, err := parseTrafficUAPI([]byte(text))
	if err != nil || again[keyA].Received != 123 {
		t.Fatal("result aliases another read")
	}
}

func TestAB21_TrafficUAPIRejectsMalformed(t *testing.T) {
	key := strings.Repeat("01", KeySize)
	zeroKey := strings.Repeat("00", KeySize)
	for name, input := range map[string]string{
		"oversized":      strings.Repeat("x", trafficMaxBytes+1),
		"nonzero-errno":  "private_key=synthetic-secret\nerrno=synthetic-secret\n\n",
		"bad-key":        "public_key=synthetic-secret\nerrno=0\n\n",
		"zero-key":       "public_key=" + zeroKey + "\nerrno=0\n\n",
		"rx-before-key":  "rx_bytes=1\nerrno=0\n\n",
		"tx-before-key":  "tx_bytes=1\nerrno=0\n\n",
		"negative-rx":    "public_key=" + key + "\nrx_bytes=-1\nerrno=0\n\n",
		"negative-tx":    "public_key=" + key + "\ntx_bytes=-1\nerrno=0\n\n",
		"plus-sign":      "public_key=" + key + "\nrx_bytes=+1\nerrno=0\n\n",
		"overflow-int64": "public_key=" + key + "\nrx_bytes=9223372036854775808\nerrno=0\n\n",
		"overflow-tx":    "public_key=" + key + "\ntx_bytes=18446744073709551615\nerrno=0\n\n",
		"empty-counter":  "public_key=" + key + "\nrx_bytes=\nerrno=0\n\n",
		"non-digit":      "public_key=" + key + "\nrx_bytes=12a\nerrno=0\n\n",
		"duplicate-rx":   "public_key=" + key + "\nrx_bytes=1\nrx_bytes=1\nerrno=0\n\n",
		"duplicate-tx":   "public_key=" + key + "\ntx_bytes=1\ntx_bytes=1\nerrno=0\n\n",
		"duplicate-key":  "public_key=" + key + "\npublic_key=" + key + "\nerrno=0\n\n",
		"missing-double": "public_key=" + key + "\nerrno=0\n",
		"trailing-data":  "errno=0\n\ntrailing=1\n",
		"missing-equals": "public_key=" + key + "\nrx_bytes\nerrno=0\n\n",
		"missing-errno":  "public_key=" + key + "\nrx_bytes=1\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseTrafficUAPI([]byte(input))
			if err == nil || got != nil {
				t.Fatalf("malformed input accepted: got=%v err=%v", got, err)
			}
			msg := err.Error()
			if strings.Contains(msg, "synthetic-secret") || strings.Contains(msg, key) {
				t.Fatalf("error leaked secret or key: %q", msg)
			}
		})
	}
}

func TestTrafficUAPIMaxInt64Counter(t *testing.T) {
	var key [KeySize]byte
	key[0] = 1
	input := fmt.Sprintf("public_key=%x\nrx_bytes=9223372036854775807\ntx_bytes=0\nerrno=0\n\n", key)
	got, err := parseTrafficUAPI([]byte(input))
	if err != nil || got[key] != (PeerTraffic{Received: 9223372036854775807, Sent: 0}) {
		t.Fatalf("max int64 counter rejected: got=%v err=%v", got, err)
	}
}

func TestAB21_TrafficSocketRead(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		request := make([]byte, 7)
		if _, err := io.ReadFull(server, request); err != nil {
			return
		}
		if string(request) != "get=1\n\n" {
			return
		}
		_, _ = io.WriteString(server, "private_key=synthetic-secret\npublic_key="+strings.Repeat("01", KeySize)+"\nrx_bytes=20\ntx_bytes=30\nerrno=0\n\n")
	}()
	got, err := readTrafficSocket(context.Background(), client, time.Second)
	_ = client.Close()
	<-done
	var key [KeySize]byte
	for i := range key {
		key[i] = 0x01
	}
	if err != nil || len(got) != 1 || got[key] != (PeerTraffic{Received: 20, Sent: 30}) {
		t.Fatalf("socket read: got=%v err=%v", got, err)
	}
}

func TestTrafficSocketCancellation(t *testing.T) {
	t.Run("canceled", func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = server.Close() }()
		defer func() { _ = client.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got, err := readTrafficSocket(ctx, client, time.Second)
		if got != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled socket read: got=%v err=%v", got, err)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = server.Close() }()
			defer func() { _ = client.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
			defer cancel()
			got, err := readTrafficSocket(ctx, client, time.Second)
			if got != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("blocked I/O: got=%v err=%v", got, err)
			}
		})
	})
}

func TestAB21_TrafficSocketSizeLimit(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		request := make([]byte, 7)
		if _, err := io.ReadFull(server, request); err != nil {
			return
		}
		_, _ = io.WriteString(server, strings.Repeat("x", trafficMaxBytes+1))
	}()
	got, err := readTrafficSocket(context.Background(), client, time.Second)
	_ = client.Close()
	<-done
	if got != nil || !errors.Is(err, errTrafficRead) {
		t.Fatalf("oversized socket response: got=%v err=%v", got, err)
	}
}

func TestTrafficUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		t.Skip("linux implements Traffic")
	}
	var m Manager
	got, err := m.Traffic(context.Background())
	if got != nil || !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Traffic() = %v, %v; want nil, ErrUnsupportedPlatform", got, err)
	}
}

func FuzzTrafficUAPI(f *testing.F) {
	f.Add([]byte("errno=0\n\n"))
	f.Add([]byte("public_key=" + strings.Repeat("01", KeySize) + "\nrx_bytes=123\ntx_bytes=456\nerrno=0\n\n"))
	f.Add(make([]byte, trafficMaxBytes+1))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := parseTrafficUAPI(raw)
		if len(raw) > trafficMaxBytes && (err == nil || got != nil) {
			t.Fatal("oversized traffic response accepted")
		}
		if err != nil && got != nil {
			t.Fatal("malformed traffic response returned partial results")
		}
		if len(got) > controlproto.MaxPeersPerView {
			t.Fatal("traffic response exceeded peer limit")
		}
	})
}
