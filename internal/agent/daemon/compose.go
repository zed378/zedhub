package daemon

import (
	"context"
	"errors"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/keys"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
)

var ErrBinding = errors.New("agent daemon: missing or invalid identity binding")

// Inputs are explicit until configuration and durable enrollment-state sources
// are specified under PG-32. Installation owns the filter, WG and state store;
// callers must supply the persisted node key, never a replacement (ADR-038).
type Inputs struct {
	Identity           *keys.Identity
	ControllerID       string
	Installation       install.Config
	Transport          control.ClientConfig
	LeaseCheckInterval time.Duration
	ShutdownTimeout    time.Duration
}

// Wiring exposes only composed components; it does not load an alternate key
// file or infer network authority from a controller URL (P1-10, AB-10).
type Wiring struct {
	Runtime   agentruntime.Config
	Installer *install.Installer
	Receiver  *agentnetmap.Receiver
	Control   *control.Client
}

// Compose constructs an already-enrolled session. Enrollment bootstrap is left
// blocked until durable identity/op-id recovery and key handoff exist (P1-10).
func Compose(in Inputs) (*Wiring, error) {
	if in.Identity == nil || !in.Installation.Enrolled || in.LeaseCheckInterval <= 0 || in.ShutdownTimeout <= 0 {
		return nil, ErrBinding
	}
	pub := in.Identity.PublicKeys()
	if pub.Machine == ([32]byte{}) || in.Installation.Local.NodePublicKey != pub.Node {
		return nil, ErrBinding
	}
	if err := wg.ValidateDeviceSpec(wg.DeviceSpec{PrivateKey: in.Installation.NodePrivateKey, PublicKey: pub.Node, MTU: wg.TunnelMTU, ListenPort: in.Installation.ListenPort}); err != nil {
		return nil, ErrBinding
	}
	installer, err := install.NewInstaller(in.Installation)
	if err != nil {
		return nil, ErrBinding
	}
	applier := viewApplier{installer: installer, machine: pub.Machine, local: in.Installation.Local}
	receiver, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: in.Installation.Local.NetworkID, NodeID: in.Installation.Local.NodeID, SelfNodePubKey: pub.Node, Applier: applier,
	})
	if err != nil {
		return nil, ErrBinding
	}
	auth, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{Identity: in.Identity, ControllerID: in.ControllerID, NetworkID: in.Installation.Local.NetworkID, NodeID: in.Installation.Local.NodeID})
	if err != nil {
		return nil, ErrBinding
	}
	transport := in.Transport
	if transport.ControllerURL != in.Installation.ControllerOrigin || transport.RootCAs == nil {
		return nil, ErrBinding
	}
	transport.Authenticator = auth
	transport.NetmapHandler = receiver
	client, err := control.NewClient(transport)
	if err != nil {
		return nil, ErrBinding
	}
	return &Wiring{Installer: installer, Receiver: receiver, Control: client, Runtime: agentruntime.Config{Keys: identityKeys{in.Identity}, Installer: installer, Control: client, Netmaps: receiver, LeaseCheckInterval: in.LeaseCheckInterval, ShutdownTimeout: in.ShutdownTimeout}}, nil
}

type identityKeys struct{ identity *keys.Identity }

func (k identityKeys) LoadMachinePublicKey(ctx context.Context) ([32]byte, error) {
	if err := ctx.Err(); err != nil {
		return [32]byte{}, err
	}
	return k.identity.PublicKeys().Machine, nil
}
