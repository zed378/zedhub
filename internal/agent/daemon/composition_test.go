package daemon

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
)

func TestComposeUsesIdentityKeyAndApprovedTimings(t *testing.T) {
	identity, err := keys.Generate()
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	pub := identity.PublicKeys()
	inputs := Inputs{
		Identity:     identity,
		ControllerID: "controller",
		Installation: install.Config{
			Local: admission.LocalIdentity{
				NetworkID:     "11111111-1111-4111-8111-111111111111",
				NodeID:        "22222222-2222-4222-8222-222222222222",
				NodePublicKey: pub.Node,
			},
			ControllerOrigin: "https://controller.example",
			ListenPort:       51820,
			Enrolled:         true,
			Filter:           noopFilter{},
			Dataplane:        noopDataplane{},
			StateStore:       noopStore{},
		},
		Transport: control.ClientConfig{
			ControllerURL: "https://controller.example",
			RootCAs:       x509.NewCertPool(),
		},
	}
	wiring, err := Compose(inputs)
	if err != nil {
		t.Fatalf("composition rejected identity-owned backend key: %v", err)
	}
	if wiring.Runtime.LeaseCheckInterval != time.Second || wiring.Runtime.ShutdownTimeout != 10*time.Second {
		t.Fatalf("runtime timings = %s/%s, want ADR-098 values", wiring.Runtime.LeaseCheckInterval, wiring.Runtime.ShutdownTimeout)
	}
}

type noopFilter struct{}

func (noopFilter) EnsureClosedTable(context.Context, bool) error { return nil }
func (noopFilter) CloseGate(context.Context) error               { return nil }
func (noopFilter) FlushLiveSets(context.Context) error           { return nil }
func (noopFilter) ReplaceSets(context.Context, admission.FilterPolicy) error {
	return nil
}
func (noopFilter) VerifyStaticSets(context.Context, admission.FilterPolicy, string) (*filter.TableSnapshot, error) {
	return nil, nil
}
func (noopFilter) OpenGate(context.Context, time.Duration) error { return nil }
func (noopFilter) DeleteTable(context.Context) error             { return nil }

type noopDataplane struct{}

func (noopDataplane) EnsureDevice(context.Context, bool) error    { return nil }
func (noopDataplane) Apply(context.Context, wg.DeviceSpec) error  { return nil }
func (noopDataplane) Verify(context.Context, wg.DeviceSpec) error { return nil }
func (noopDataplane) Isolate(context.Context) error               { return nil }
func (noopDataplane) Teardown(context.Context) error              { return nil }

type noopStore struct{}

func (noopStore) CurrentBootID() ([16]byte, error) { return [16]byte{}, nil }
func (noopStore) Load(state.ExpectedBinding, bool) (*state.Record, bool, error) {
	return nil, false, nil
}
func (noopStore) Save(state.Record) error { return nil }
func (noopStore) Invalidate() error       { return nil }
