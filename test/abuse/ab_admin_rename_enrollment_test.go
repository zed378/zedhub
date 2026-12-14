package abuse

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/admin"
)

func TestAB01_AdminRenamePreservesLoopbackEnrollment(t *testing.T) {
	h := newEnrollGapHarness(t, "100.64.90.0/24", 3600)
	identity, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	network := h.netA.NetworkID
	_, key := h.issueKey(t, network, false, time.Hour)
	self, err := h.enrollRPC(t, identity, network, key, []byte("rename-node-op"))
	if err != nil {
		t.Fatal(err)
	}
	if len(self.GetAddresses()) != 2 || len(self.GetNodePublicKey()) != 32 {
		t.Fatal("enrollment omitted dual-stack addresses or node public key")
	}

	opts := adminTestOpts(0)
	opts.Now = h.clock.Now
	run := func(action string, flags ...string) []string {
		t.Helper()
		args := []string{"admin", "node", action, self.GetNodeId(), "--db", h.dbPath, "--network", h.netA.Name}
		var out, diagnostic bytes.Buffer
		if code := admin.RunWithOptions(t.Context(), append(args, flags...), &out, &diagnostic, "test", opts); code != admin.ExitOK {
			t.Fatalf("node %s exited %d", action, code)
		}
		return strings.Fields(out.String())
	}
	run("rename", "--name", "web-01")
	fields := run("inspect")
	want := []string{"id=" + self.GetNodeId(), "network_id=" + network.String(), "name=web-01", "state=active", "node_key=" + hex.EncodeToString(self.GetNodePublicKey())}
	for _, cidr := range self.GetAddresses() {
		addr := netip.MustParsePrefix(cidr).Addr()
		if addr.Is4() {
			want = append(want, "ipv4="+addr.String())
		} else {
			want = append(want, "ipv6="+addr.String())
		}
	}
	for _, field := range want {
		if !slices.Contains(fields, field) {
			name, _, _ := strings.Cut(field, "=")
			t.Errorf("node inspect after rename has missing or incorrect %s", name)
		}
	}
}
