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
)

var ErrBinding = errors.New("agent daemon: missing or invalid identity binding")

// Inputs are explicit until the process-level bootstrap loads validated
// configuration and durable enrollment identity (ADR-097). Installation owns
// the filter, WG manager and protected state store.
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

// Compose constructs an already-enrolled session. Key handoff is taken only
// from the persisted node identity; caller-supplied installation key bytes are
// ignored (ADR-038, AB-21).
func Compose(in Inputs) (*Wiring, error) {
	if in.Identity == nil || !in.Installation.Enrolled || in.LeaseCheckInterval < 0 || in.ShutdownTimeout < 0 {
		return nil, ErrBinding
	}
	if in.LeaseCheckInterval == 0 {
		in.LeaseCheckInterval = time.Second
	}
	if in.ShutdownTimeout == 0 {
		in.ShutdownTimeout = 10 * time.Second
	}
	pub := in.Identity.PublicKeys()
	if pub.Machine == ([32]byte{}) || in.Installation.Local.NodePublicKey != pub.Node {
		return nil, ErrBinding
	}
	privateKey, err := in.Identity.WireGuardPrivateKey()
	if err != nil {
		return nil, ErrBinding
	}
	in.Installation.NodePrivateKey = privateKey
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
