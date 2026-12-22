package discovery

import (
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func mustAP(s string) netip.AddrPort {
	return netip.MustParseAddrPort(s)
}

func relay(id string, stunPort uint32, addrs ...string) *controlv1.RelayEntry {
	return &controlv1.RelayEntry{
		RelayId:       id,
		Hostname:      "relay-" + id + ".invalid",
		TlsServerName: "relay-" + id + ".invalid",
		TcpPort:       443,
		UdpStunPort:   stunPort,
		Addresses:     addrs,
	}
}

func TestRelayMapTargetsTable(t *testing.T) {
	cases := []struct {
		name string
		rm   *controlv1.RelayMap
		want []netip.AddrPort
	}{
		{
			name: "nil map",
			rm:   nil,
			want: nil,
		},
		{
			name: "empty relays",
			rm:   &controlv1.RelayMap{Revision: 1},
			want: nil,
		},
		{
			name: "nil entry skipped",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					nil,
					relay("r1", 3478, "198.51.100.1"),
				},
			},
			want: []netip.AddrPort{mustAP("198.51.100.1:3478")},
		},
		{
			name: "port zero disables STUN",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 0, "198.51.100.1", "2001:db8::1"),
					relay("r2", 3479, "198.51.100.2"),
				},
			},
			want: []netip.AddrPort{mustAP("198.51.100.2:3479")},
		},
		{
			name: "port above uint16 skipped without truncation",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", math.MaxUint16+3478, "198.51.100.1"),
					relay("r2", math.MaxUint32, "198.51.100.2"),
					relay("r3", 3478, "198.51.100.3"),
				},
			},
			want: []netip.AddrPort{mustAP("198.51.100.3:3478")},
		},
		{
			name: "hostname only never resolved",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					{
						RelayId:       "r1",
						Hostname:      "stun.example.invalid",
						TlsServerName: "stun.example.invalid",
						UdpStunPort:   3478,
					},
					relay("r2", 3478, "localhost", "relay.example.invalid", "198.51.100.1:3478"),
				},
			},
			want: nil,
		},
		{
			name: "bad addresses skipped",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478,
						"",
						"not-an-ip",
						"198.51.100.1:3478",
						"::ffff:198.51.100.2",
						"0.0.0.0",
						"::",
						"127.0.0.1",
						"127.0.0.99",
						"::1",
						"224.0.0.1",
						"239.1.2.3",
						"ff02::1",
						"255.255.255.255",
						"fe80::1%eth0",
						"2001:db8::99%eth0",
						"198.51.100.5",
						"2001:db8::5",
					),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.5:3478"),
				mustAP("[2001:db8::5]:3478"),
			},
		},
		{
			name: "duplicates removed within and across relays",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1", "198.51.100.1", "2001:db8::1"),
					relay("r2", 3478, "198.51.100.1", "198.51.100.2", "2001:db8::1"),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.1:3478"),
				mustAP("[2001:db8::1]:3478"),
				mustAP("198.51.100.2:3478"),
			},
		},
		{
			name: "same IP with different ports are distinct targets",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1"),
					relay("r2", 3480, "198.51.100.1"),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.1:3478"),
				mustAP("198.51.100.1:3480"),
			},
		},
		{
			name: "prefer different relays before second address of same relay and family",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1", "198.51.100.2", "198.51.100.3"),
					relay("r2", 3478, "198.51.100.10", "198.51.100.11"),
					relay("r3", 3478, "198.51.100.20"),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.1:3478"),
				mustAP("198.51.100.10:3478"),
				mustAP("198.51.100.20:3478"),
				mustAP("198.51.100.2:3478"),
				mustAP("198.51.100.11:3478"),
				mustAP("198.51.100.3:3478"),
			},
		},
		{
			name: "capped at MaxServers across 10 IPv4 relays",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r01", 3478, "198.51.100.1"),
					relay("r02", 3478, "198.51.100.2"),
					relay("r03", 3478, "198.51.100.3"),
					relay("r04", 3478, "198.51.100.4"),
					relay("r05", 3478, "198.51.100.5"),
					relay("r06", 3478, "198.51.100.6"),
					relay("r07", 3478, "198.51.100.7"),
					relay("r08", 3478, "198.51.100.8"),
					relay("r09", 3478, "198.51.100.9"),
					relay("r10", 3478, "198.51.100.10"),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.1:3478"),
				mustAP("198.51.100.2:3478"),
				mustAP("198.51.100.3:3478"),
				mustAP("198.51.100.4:3478"),
				mustAP("198.51.100.5:3478"),
				mustAP("198.51.100.6:3478"),
				mustAP("198.51.100.7:3478"),
				mustAP("198.51.100.8:3478"),
			},
		},
		{
			name: "dual-stack cap keeps both families across distinct relays",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1", "2001:db8::1"),
					relay("r2", 3478, "198.51.100.2", "2001:db8::2"),
					relay("r3", 3478, "198.51.100.3", "2001:db8::3"),
					relay("r4", 3478, "198.51.100.4", "2001:db8::4"),
					relay("r5", 3478, "198.51.100.5", "2001:db8::5"),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.1:3478"),
				mustAP("[2001:db8::1]:3478"),
				mustAP("198.51.100.2:3478"),
				mustAP("[2001:db8::2]:3478"),
				mustAP("198.51.100.3:3478"),
				mustAP("[2001:db8::3]:3478"),
				mustAP("198.51.100.4:3478"),
				mustAP("[2001:db8::4]:3478"),
			},
		},
		{
			name: "duplicate relay_id merges deterministically before next round",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r1", 3478, "198.51.100.1"),
					relay("r1", 3478, "198.51.100.2"),
					relay("r2", 3478, "198.51.100.10"),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.1:3478"),
				mustAP("198.51.100.10:3478"),
				mustAP("198.51.100.2:3478"),
			},
		},
		{
			name: "deterministic regardless of relay and address input order",
			rm: &controlv1.RelayMap{
				Revision: 1,
				Relays: []*controlv1.RelayEntry{
					relay("r3", 3478, "2001:db8::30", "198.51.100.30"),
					relay("r1", 3478, "198.51.100.3", "198.51.100.1", "2001:db8::1"),
					relay("r2", 3478, "198.51.100.20", "198.51.100.10"),
				},
			},
			want: []netip.AddrPort{
				mustAP("198.51.100.1:3478"),
				mustAP("[2001:db8::1]:3478"),
				mustAP("198.51.100.10:3478"),
				mustAP("198.51.100.30:3478"),
				mustAP("[2001:db8::30]:3478"),
				mustAP("198.51.100.3:3478"),
				mustAP("198.51.100.20:3478"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var before *controlv1.RelayMap
			if tc.rm != nil {
				before = proto.Clone(tc.rm).(*controlv1.RelayMap)
			}
			got := RelayMapTargets(tc.rm)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("RelayMapTargets = %v, want %v", got, tc.want)
			}
			if before != nil && !proto.Equal(tc.rm, before) {
				t.Fatal("RelayMapTargets mutated caller RelayMap")
			}
		})
	}
}

func FuzzRelayMapTargets(f *testing.F) {
	f.Add("r1", uint32(3478), "198.51.100.1,2001:db8::1", "r2", uint32(3479), "198.51.100.2,::ffff:198.51.100.3")
	f.Add("r1", uint32(0), "198.51.100.1", "r2", uint32(math.MaxUint16+1), "198.51.100.2")
	f.Add("r1", uint32(3478), "127.0.0.1,::1,0.0.0.0,::,224.0.0.1,ff02::1,255.255.255.255,fe80::1%eth0", "r1", uint32(3478), "198.51.100.5,198.51.100.6")
	f.Add("", uint32(3478), "relay.example.invalid,198.51.100.1:3478,", "z", uint32(1), "203.0.113.1")

	f.Fuzz(func(t *testing.T, id1 string, p1 uint32, addrs1 string, id2 string, p2 uint32, addrs2 string) {
		a1 := strings.Split(addrs1, ",")
		a2 := strings.Split(addrs2, ",")
		rm := &controlv1.RelayMap{
			Revision: 1,
			Relays: []*controlv1.RelayEntry{
				relay(id1, p1, a1...),
				relay(id2, p2, a2...),
			},
		}
		got := RelayMapTargets(rm)
		if len(got) > stunclient.MaxServers {
			t.Fatalf("len(got) = %d > MaxServers %d", len(got), stunclient.MaxServers)
		}
		seen := make(map[netip.AddrPort]struct{}, len(got))
		for _, ap := range got {
			if !ap.IsValid() || ap.Port() == 0 {
				t.Fatalf("invalid target: %v", ap)
			}
			a := ap.Addr()
			if a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a == broadcastV4 {
				t.Fatalf("forbidden address returned: %v", ap)
			}
			if _, dup := seen[ap]; dup {
				t.Fatalf("duplicate target: %v", ap)
			}
			seen[ap] = struct{}{}
		}

		// Reversing relay and address order must produce the exact same result.
		revA1 := slices.Clone(a1)
		revA2 := slices.Clone(a2)
		slices.Reverse(revA1)
		slices.Reverse(revA2)
		rmRev := &controlv1.RelayMap{
			Revision: 1,
			Relays: []*controlv1.RelayEntry{
				relay(id2, p2, revA2...),
				relay(id1, p1, revA1...),
			},
		}
		if gotRev := RelayMapTargets(rmRev); !slices.Equal(got, gotRev) {
			t.Fatalf("non-deterministic result:\n got: %v\n rev: %v", got, gotRev)
		}
	})
}
