//go:build linux

package hostlinux

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// AB-10/12, ADR-055: exercise the host constructor and real nft subprocess
// boundary, not a filter mock. This script never invokes nft or changes a host.
func TestAB10_HostBarrierSubprocessFailure(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, mode); err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := os.ReadFile("../filter/testdata/closed.json")
	if err != nil {
		t.Fatal(err)
	}
	fixture = []byte(strings.ReplaceAll(string(fixture), "zhlab-smoke", "zedhub_filter"))
	// The agent lists the structure of the table and each set alone (ADR-204), so
	// every state is one file for the structure and one for each set.
	writeState := func(state string, elements map[string]string) {
		t.Helper()
		var root struct {
			NFTables []map[string]json.RawMessage `json:"nftables"`
		}
		if err := json.Unmarshal(fixture, &root); err != nil {
			t.Fatal(err)
		}
		marshal := func(v any) []byte {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		write(state+".table", marshal(root), 0600)
		for _, entry := range root.NFTables {
			raw, ok := entry["set"]
			if !ok {
				continue
			}
			var set map[string]json.RawMessage
			var name string
			if err := errors.Join(json.Unmarshal(raw, &set), json.Unmarshal(set["name"], &name)); err != nil {
				t.Fatal(err)
			}
			if elem, ok := elements[name]; ok {
				set["elem"] = json.RawMessage(elem)
			}
			write(state+"."+name, marshal(map[string]any{"nftables": []any{root.NFTables[0], map[string]any{"set": set}}}), 0600)
		}
	}
	self := `["100.64.0.1"]`
	writeState("empty", nil)
	writeState("closed", map[string]string{"self4": self})
	writeState("open", map[string]string{"self4": self, "gate_open": `[{"elem":{"val":"zhlab-wg","timeout":30,"expires":29}}]`})
	// Positional arguments are fixed nft flags. Paths come from the executable's
	// directory, so no environment changes or shell interpolation are required.
	write("nft", []byte(`#!/bin/sh
set -eu
cd "$(dirname "$0")"
printf '%s\n' "$*" >> calls
case "$1" in
--version) echo 'nftables v1.1.6 (test)'; exit 0;;
-j)
  if [ ! -f current ]; then echo 'No such file or directory' >&2; exit 1; fi
  case "$*" in
  '-j -t list table inet zedhub_filter') cat "$(cat current).table";;
  '-j list set inet zedhub_filter '*) cat "$(cat current).$6";;
  *) exit 2;;
  esac
  exit 0;;
esac
body=$(cat)
printf '%s\n' "$body" >> calls
case "$body" in
*'flush set inet zedhub_filter self4'*)
  if [ -f fail ]; then rm fail; echo 'injected barrier ReplaceSets failure' >&2; exit 1; fi
  echo closed > current;;
*'add element inet zedhub_filter gate_open'*) echo open > current;;
*'flush set inet zedhub_filter gate_open'*)
  if [ -f installed ]; then echo closed > current; else echo empty > current; fi;;
*'table inet zedhub_filter'*) echo empty > current;;
esac
case "$body" in *'flush set inet zedhub_filter self4'*) touch installed;; esac
`), 0700)
	f, err := newFilter(filter.Config{TableName: "zedhub_filter", InterfaceName: "zhlab-wg", NFTBinary: filepath.Join(dir, "nft")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	local := admission.LocalIdentity{NetworkID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222", NodePublicKey: [32]byte{1}}
	key, err := wg.NewPrivateKey([32]byte{0x41})
	if err != nil {
		t.Fatal(err)
	}
	dp := &barrierDevice{}
	i, err := install.NewInstaller(install.Config{Local: local, NodePrivateKey: key, ControllerOrigin: "https://controller.example", Filter: f, Dataplane: dp, StateStore: &barrierStore{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	if err := i.Start(ctx, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	views, err := adapters.NewViews(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer views.Detach()
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{NetworkID: local.NetworkID, NodeID: local.NodeID, SelfNodePubKey: local.NodePublicKey, Applier: barrierApplier{i, views, local}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	snapshot := &controlv1.NetmapSnapshot{Self: &controlv1.SelfNode{NodeId: local.NodeID, NetworkId: local.NetworkID, NodePublicKey: local.NodePublicKey[:], LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, Addresses: []string{"100.64.0.1/32", "fd7a:115c:a1e0::1/128"}, NodeKeyExpiresUnixS: now + 3600}}
	env := &controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: local.NetworkID, RecipientNodeId: local.NodeID, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseIssuedUnixS: now, LeaseExpiresUnixS: now + 1800, Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: snapshot}}
	if err := r.HandleNetmap(ctx, env); err != nil {
		t.Fatal(err)
	}
	if !dp.up || !i.Status().GateOpen {
		t.Fatal("initial barrier did not open")
	}
	_, generation := views.Installed()
	write("fail", nil, 0600)
	delta := &controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: local.NetworkID, RecipientNodeId: local.NodeID, HistoryEpoch: 1, BaseSeq: 1, Seq: 2, PolicyRevision: 2, Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}}
	err = r.HandleNetmap(ctx, delta)
	if !errors.Is(err, filter.ErrTransactionFailed) || !errors.Is(err, install.ErrFilterUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, filter.ErrTransactionUnknownOutcome) {
		t.Fatalf("first filter failure misclassified: %v (writer cause: %v)", err, context.Cause(ctx))
	}
	if context.Cause(ctx) != nil || generation.Err() == nil || dp.up || dp.isolations != 1 || i.Status().GateOpen {
		t.Fatalf("containment: cause=%v generation=%v up=%v isolations=%d", context.Cause(ctx), generation.Err(), dp.up, dp.isolations)
	}
	// A normal exit 1 must not poison the manager as an unknown outcome.
	if err := f.CloseGate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "fail")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failure script was not reached")
	}
}

type barrierDevice struct {
	up         bool
	isolations int
}

func (*barrierDevice) EnsureDevice(context.Context, bool) error     { return nil }
func (d *barrierDevice) Apply(context.Context, wg.DeviceSpec) error { d.up = true; return nil }
func (*barrierDevice) Verify(context.Context, wg.DeviceSpec) error  { return nil }
func (d *barrierDevice) Isolate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.up = false
	d.isolations++
	return nil
}
func (d *barrierDevice) Teardown(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.up = false
	return nil
}

type barrierStore struct{ record *state.Record }

func (*barrierStore) CurrentBootID() ([16]byte, error) { return [16]byte{1}, nil }
func (s *barrierStore) Load(state.ExpectedBinding, bool) (*state.Record, bool, error) {
	return s.record, s.record != nil, nil
}
func (s *barrierStore) Save(r state.Record) error { s.record = &r; return nil }
func (*barrierStore) Invalidate() error           { return errors.New("unexpected invalidation") }

// The receiver owns serialization, as in bootstrap.installedApplier (U150).
type barrierApplier struct {
	installer *install.Installer
	views     *adapters.Views
	local     admission.LocalIdentity
}

func (a barrierApplier) OnIntegrityError(ctx context.Context, _ error) {
	a.views.Detach()
	_ = a.installer.CloseGateOnExpiry(ctx)
}
func (a barrierApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	a.views.Detach()
	v := admission.View{NetworkID: a.local.NetworkID, RecipientNodeID: a.local.NodeID, HistoryEpoch: c.HistoryEpoch, Seq: c.Seq, PolicyRevision: c.PolicyRevision, IsSnapshot: c.IsSnapshot, EnvelopeDigest: c.EnvelopeDigest, AuthDigest: c.AuthDigest, Self: admission.SelfConfig{NetworkID: a.local.NetworkID, NodeID: a.local.NodeID, NodePublicKey: a.local.NodePublicKey, LifecycleState: admission.LifecycleActive, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}, NodeKeyExpiresUnixS: c.EffectiveView.GetSelf().GetNodeKeyExpiresUnixS()}}
	if c.IsSnapshot {
		v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = c.LeaseIssuedUnixS, c.LeaseExpiresUnixS
	} else {
		v.BaseSeq = c.Seq - 1
	}
	if err := a.installer.Apply(ctx, v, [32]byte{2}); err != nil {
		return err
	}
	return a.views.Publish(adapters.InstalledView{Installation: a.installer.Status(), Deadline: c.MonotonicDeadline, Netmap: agentnetmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: c.HistoryEpoch, Seq: c.Seq, PolicyRevision: c.PolicyRevision, LeaseExpiresUnixS: c.LeaseExpiresUnixS}})
}
