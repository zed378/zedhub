package admin_test

import (
	"bytes"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// AB-20/ADR-035: every admin dispatch must refuse an unprivileged caller
// before parsing attacker-selected arguments or accessing host storage.
func TestAB20_R52EveryAdminCommandChecksPrivilegeFirst(t *testing.T) {
	for _, command := range [][]string{
		{"bootstrap"},
		{"network", "create"}, {"network", "list"}, {"network", "get"},
		{"network", "inspect"}, {"network", "update"}, {"network", "delete"},
		{"preauth-key", "create"}, {"preauth-key", "list"}, {"preauth-key", "revoke"},
		{"node", "list"}, {"node", "get"}, {"node", "inspect"}, {"node", "rename"},
		{"node", "set-endpoint"}, {"node", "disable"}, {"node", "enable"}, {"node", "remove"},
		{"grant", "create"}, {"grant", "list"}, {"grant", "revoke"},
	} {
		t.Run(strings.Join(command, "/"), func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			args := append([]string{"admin"}, command...)
			args = append(args, "--db", filepath.Join(t.TempDir(), "absent.db"), "--unknown=R52_SYNTHETIC_INPUT")
			// Other guard methods are deliberately absent: any storage access
			// before denial is a failure of the ADR-035 boundary.
			guard := hygieneFailureGuard{err: admin.ErrPermissionDenied}
			code := admin.RunWithOptions(t.Context(), args, &out, &diagnostic, "test", admin.Options{HostGuard: guard})
			if code != admin.ExitDenied || out.Len() != 0 || diagnostic.Len() == 0 {
				t.Fatalf("privilege refusal: exit=%d stdout bytes=%d stderr bytes=%d", code, out.Len(), diagnostic.Len())
			}
			if strings.Contains(diagnostic.String(), "R52_SYNTHETIC_INPUT") {
				t.Fatal("untrusted input reached privilege diagnostic")
			}
		})
	}
}

// AB-15/ADR-035: host root has global authority, but a supplied network must
// still scope the actual object. Substituting it must not mutate another network.
func TestAB15_R52CrossNetworkAdminTargetsLeaveStateUnchanged(t *testing.T) {
	ctx := t.Context()
	dbPath := initTestDB(t)
	opts := testOpts(0)
	pepperPath := writeTestPepperFile(t, filepath.Join(t.TempDir(), "secrets"))
	var out, diagnostic bytes.Buffer
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		args = append(args, "--db", dbPath)
		if code := admin.RunWithOptions(ctx, args, &out, &diagnostic, "test", opts); code != want {
			t.Fatalf("admin exit=%d want=%d", code, want)
		}
		return out.String()
	}
	run(admin.ExitOK, "admin", "bootstrap")
	run(admin.ExitOK, "admin", "network", "create", "--name", "scope-a", "--ipv4-prefix", "10.72.0.0/24")
	run(admin.ExitOK, "admin", "network", "create", "--name", "scope-b", "--ipv4-prefix", "10.73.0.0/24")
	repo, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	network, err := repo.GetNetworkByName(ctx, "scope-a")
	if err != nil {
		t.Fatal(err)
	}
	pep, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	pepBytes, ok := pep.Bytes()
	if !ok {
		t.Fatal("missing synthetic pepper")
	}
	defer clear(pepBytes[:])
	var nodes []string
	for i := range 2 {
		issued := run(admin.ExitOK, "admin", "preauth-key", "create", "--network", "scope-a", "--pepper-file", pepperPath)
		var token string
		for _, field := range strings.Fields(issued) {
			if strings.HasPrefix(field, "key=") {
				token = strings.TrimPrefix(field, "key=")
			}
		}
		if token == "" {
			t.Fatal("issuance omitted credential")
		}
		var machine, node [32]byte
		machine[0], node[0] = byte(i+1), byte(i+11)
		enrolled, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID: network.NetworkID, ClientOpID: []byte{byte(i + 1), 0x52},
			MachinePubKey: machine, NodePubKey: node, NodeName: "scope-" + string(rune('a'+i)),
			PresentedToken: []byte(token), Pepper: pepBytes, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: opts.Now().Unix(), RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit: store.AuditInput{Actor: "test", Action: "node.enroll", TargetType: "node", Outcome: "success", OccurredAt: opts.Now().Unix()},
		})
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, enrolled.Node.Node.NodeID.String())
	}
	run(admin.ExitOK, "admin", "grant", "create", "--network", "scope-a", "--source", nodes[0], "--dest", nodes[1])
	// Snapshot real repository results, including revisions and audit, so an
	// error after a partial write cannot satisfy the AB-15 assertions.
	snapshot := func() []any {
		t.Helper()
		audits, err := repo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		state := []any{audits}
		for _, name := range []string{"scope-a", "scope-b"} {
			n, err := repo.GetNetworkByName(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			members, err := repo.ListNodes(ctx, n.NetworkID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			grants, err := repo.ListEchoGrants(ctx, n.NetworkID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			state = append(state, n, members, grants)
		}
		return state
	}
	before := snapshot()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"inspect", []string{"node", "get", nodes[0]}},
		{"rename", []string{"node", "rename", nodes[0], "--name", "stolen"}},
		{"endpoint", []string{"node", "set-endpoint", nodes[0], "--endpoint", "198.51.100.52:51820"}},
		{"disable", []string{"node", "disable", nodes[0]}},
		{"enable", []string{"node", "enable", nodes[0]}},
		{"remove", []string{"node", "remove", nodes[0]}},
		{"grant-create", []string{"grant", "create", "--source", nodes[0], "--dest", nodes[1]}},
		{"grant-revoke", []string{"grant", "revoke", "--source", nodes[0], "--dest", nodes[1]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"admin"}, tc.args...)
			args = append(args, "--network", "scope-b")
			if output := run(admin.ExitNotFound, args...); output != "" {
				t.Fatal("cross-network request disclosed an object or claimed success")
			}
			if !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("cross-network request changed node, network, grant or audit state")
			}
		})
	}
	// A correct-scope mutation is the positive control for the same command path.
	run(admin.ExitOK, "admin", "node", "rename", nodes[0], "--network", "scope-a", "--name", "authorized")
	if reflect.DeepEqual(before, snapshot()) {
		t.Fatal("correct-scope rename did not change persistent state")
	}
}
