package localapi

import "testing"

func TestAB20_PeerGroupDecision(t *testing.T) {
	for _, tc := range []struct {
		name     string
		uid      uint32
		groups   []uint32
		operator uint32
		allow    bool
	}{
		{"root", 0, nil, 0, true},
		{"root-with-group", 0, []uint32{20}, 42, true},
		{"no-operator", 501, []uint32{0, 42}, 0, false},
		{"primary", 501, []uint32{42, 20}, 42, true},
		{"supplementary", 501, []uint32{20, 42}, 42, true},
		{"unrelated", 501, []uint32{20, 80}, 42, false},
		{"empty", 501, nil, 42, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if peerGroupAllowed(tc.uid, tc.groups, tc.operator) != tc.allow {
				t.Fatal("incorrect peer group decision")
			}
		})
	}
}

func TestAB20_XucredValidation(t *testing.T) {
	groups := make([]uint32, 16)
	groups[0], groups[15] = 20, 42
	truncated := make([]uint32, 17)
	truncated[0], truncated[16] = 20, 42
	for _, tc := range []struct {
		name    string
		version uint32
		count   int
		groups  []uint32
		ok      bool
		allow   bool
	}{
		{"primary-only", 0, 1, groups, true, false},
		{"last-visible-group", 0, 16, groups, true, true},
		{"beyond-kernel-limit", 0, 16, truncated, true, false},
		{"bad-version", 1, 16, groups, false, false},
		{"negative-count", 0, -1, groups, false, false},
		{"zero-count", 0, 0, groups, false, false},
		{"overflow-count", 0, 17, append(append([]uint32(nil), groups...), 42), false, false},
		{"short-array", 0, 16, groups[:1], false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred, err := xucredPeer(tc.version, 501, tc.count, tc.groups)
			if (err == nil) != tc.ok {
				t.Fatal("incorrect xucred validation")
			}
			if !tc.ok {
				if cred != nil {
					t.Fatal("invalid credentials retained authority")
				}
				return
			}
			if !cred.kernelGroups || len(cred.groups) != tc.count || cred.gid != 20 || peerGroupAllowed(cred.uid, cred.groups, 42) != tc.allow {
				t.Fatal("credentials included groups outside the kernel count")
			}
		})
	}
}
