package abuse

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
)

// AB-20/AB-21: every downstream P1 command must check ADR-075 authority
// before parsing caller input or reading database or pepper paths.
func TestAB20_AB21_AdminSurfaceDeniedBeforeInputAndStorage(t *testing.T) {
	for _, command := range [][]string{
		{"bootstrap"},
		{"network", "create"}, {"network", "list"}, {"network", "get"},
		{"network", "update"}, {"network", "delete"},
		{"preauth-key", "create"}, {"preauth-key", "list"}, {"preauth-key", "revoke"},
		{"node", "list"}, {"node", "get"}, {"node", "rename"},
		{"node", "set-endpoint"}, {"node", "disable"}, {"node", "enable"}, {"node", "remove"},
		{"grant", "create"}, {"grant", "list"}, {"grant", "revoke"},
	} {
		t.Run(command[0]+"/"+command[len(command)-1], func(t *testing.T) {
			args := append([]string{"admin"}, command...)
			args = append(args, "--db", filepath.Join(t.TempDir(), "missing.db"), "--unknown=U220_INPUT_CANARY")
			var out, diagnostic bytes.Buffer
			code := admin.RunWithOptions(t.Context(), args, &out, &diagnostic, "test", adminTestOpts(1000))
			if code != admin.ExitDenied || out.Len() != 0 || diagnostic.String() != "error: "+admin.ErrPermissionDenied.Error()+"\n" {
				t.Fatal("admin authority check did not precede input/storage handling")
			}
		})
	}
}
