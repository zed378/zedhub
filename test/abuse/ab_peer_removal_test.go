package abuse

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/wg"
)

// AB-10/11/12: only host I/O is substituted. Admission, ruleset rendering and
// the real durable-ordering installer execute for both generations.
type removalFilter struct {
	abRuntimeFilter
	script string
	live   bool
	cancel context.CancelFunc
}

func (f *removalFilter) CloseGate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.abRuntimeFilter.CloseGate(ctx)
}
func (f *removalFilter) FlushLiveSets(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.live = false
	return nil
}
func (f *removalFilter) ReplaceSets(ctx context.Context, p admission.FilterPolicy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.isOpen() {
		return errors.New("replacement with gate open")
	}
	s, err := filter.RenderReplaceSets("zhlab-removal", p)
	if err != nil {
		return err
	}
	f.script, f.live = s, false
	if f.cancel != nil {
		f.cancel()
	}
	return nil
}

type removalDevice struct {
	abRuntimeDataplane
	filter *removalFilter
	spec   wg.DeviceSpec
	routes []netip.Prefix
}

func (d *removalDevice) Apply(ctx context.Context, s wg.DeviceSpec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.filter.isOpen() || d.filter.live {
		return errors.New("peer replacement before barrier")
	}
	if err := wg.ValidateDeviceSpec(s); err != nil {
		return err
	}
	d.spec, d.routes = s, nil
	for _, p := range s.Peers {
		d.routes = append(d.routes, p.AllowedIPs...)
	}
	return nil
}
func (d *removalDevice) Verify(ctx context.Context, s wg.DeviceSpec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !reflect.DeepEqual(s, d.spec) {
		return wg.ErrVerificationMismatch
	}
	return nil
}
func (d *removalDevice) Isolate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("unbounded isolation")
	}
	d.spec, d.routes = wg.DeviceSpec{}, nil
	return d.abRuntimeDataplane.Isolate(ctx)
}

func TestAB10_AB11_AB12_PeerRemovalBarrier(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(map[bool]string{false: "removal", true: "canceled_removal"}[canceled], func(t *testing.T) {
			f := &removalFilter{}
			d := &removalDevice{filter: f}
			i := newABRuntimeInstaller(t, f, d, &abRuntimeStore{}, newABRuntimeClock(1000))
			ctx := context.Background()
			if err := i.Start(ctx, abRuntimeMachinePub()); err != nil {
				t.Fatal(err)
			}
			v := admission.View{NetworkID: abRuntimeNetUUID, RecipientNodeID: abRuntimeNodeUUID,
				HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, IsSnapshot: true,
				LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 4600, AuthDigest: [32]byte{1}, EnvelopeDigest: [32]byte{2},
				Self: admission.SelfConfig{NetworkID: abRuntimeNetUUID, NodeID: abRuntimeNodeUUID,
					NodePublicKey: abRuntimeNodePub(), LifecycleState: admission.LifecycleActive,
					Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd12::1/128")}, NodeKeyExpiresUnixS: 10000}}
			for n, id := range []string{abRuntimePeerUUID, "44444444-4444-4444-8444-444444444444"} {
				ips := [][]netip.Prefix{{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd12::2/128")}, {netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("fd12::3/128")}}[n]
				v.Peers = append(v.Peers, admission.PeerConfig{NodeID: id, NodePublicKey: [32]byte{byte(n + 20)}, LifecycleState: admission.LifecycleActive, NodeKeyExpiresUnixS: 10000, AllowedIPs: ips, MayInitiateEcho: true})
			}
			if err := i.Apply(ctx, v, abRuntimeMachinePub()); err != nil {
				t.Fatal(err)
			}
			if len(d.spec.Peers) != 2 || len(d.routes) != 4 {
				t.Fatal("initial peer routes missing")
			}
			f.live = true
			v.IsSnapshot, v.BaseSeq, v.Seq, v.PolicyRevision = false, 1, 2, 2
			v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = 0, 0
			v.AuthDigest, v.EnvelopeDigest = [32]byte{3}, [32]byte{4}
			v.Peers = v.Peers[:1]
			applyCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if canceled {
				f.cancel = cancel
			}
			err := i.Apply(applyCtx, v, abRuntimeMachinePub())
			if canceled {
				if !errors.Is(err, context.Canceled) || !errors.Is(err, install.ErrFilterUnavailable) || errors.Is(err, install.ErrFilterIsolationFailed) {
					t.Fatalf("canceled removal must isolate without terminal latch: %v", err)
				}
				if i.Status().GateOpen || i.Status().IsolationFailed || d.isolations() != 1 || len(d.routes) != 0 {
					t.Fatal("canceled removal retained attachment")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if !i.Status().GateOpen || len(d.spec.Peers) != 1 || !reflect.DeepEqual(d.routes, v.Peers[0].AllowedIPs) {
					t.Fatal("removal retained peer or routes")
				}
			}
			for _, wanted := range []string{"flush set inet zhlab-removal live4\n", "flush set inet zhlab-removal live6\n"} {
				if !strings.Contains(f.script, wanted) {
					t.Fatal("removal failed to flush live tuples")
				}
			}
			if f.live || strings.Contains(f.script, "100.64.0.3") || strings.Contains(f.script, "fd12::3") || strings.Contains(f.script, "delete element") {
				t.Fatal("removed permission retained or removed by fragile element deletion")
			}
			if !canceled && i.Status().LeaseExpiresUnixS != 4600 {
				t.Fatal("delta refreshed lease")
			}
		})
	}
}
