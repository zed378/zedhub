package install

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// PG-51 / ADR-171: an agent upgrade or downgrade restarts the process, so the
// digest in the durable record is compared with a view of the other version.
func TestAB10_ProtocolChangeAcrossRestartKeepsPersistedPolicy(t *testing.T) {
	ctx := context.Background()
	h := &harness{}
	for n, minor := range []uint32{0, 1, 0} {
		r, _, _, _, _ := pathReceiver(t, h)
		if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: minor}); err != nil {
			t.Fatal(err)
		}
		env := pathSnapshot()
		env.ProtocolMinor, env.Seq = minor, uint64(n+1)
		if minor == 1 {
			env.GetSnapshot().RelayMap = &controlv1.RelayMap{Revision: 3, Relays: []*controlv1.RelayEntry{{
				RelayId: "55555555-5555-4555-8555-555555555555", Hostname: "relay-1.zhlab.test",
				TlsServerName: "relay-1.zhlab.test", TcpPort: 443,
			}}}
		}
		if err := r.HandleNetmap(ctx, env); err != nil {
			t.Fatalf("start %d on 1.%d refused the unchanged policy: %v", n+1, minor, err)
		}
		if !h.open || h.rec == nil || !h.rec.HasCommitted || h.rec.CommittedInstall.PolicyRevision != 1 {
			t.Fatalf("start %d on 1.%d: view not installed", n+1, minor)
		}
	}
}
