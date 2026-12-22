package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	faultSnapshotPolicyRevision = uint64(5)
	faultSyntheticPeerID        = "11111111-1111-4111-8111-111111111111"
	faultSyntheticPeerV4        = "100.64.20.250/32"
	faultSyntheticPeerV6        = "fd00:dead::250/128"
)

// FaultMode selects which delta fault the S4(e) lab controller injects after
// the initial snapshot opens gate_open.
type FaultMode string

const (
	FaultSameRevConflict FaultMode = "same-rev-conflict"
	FaultRevRegression   FaultMode = "rev-regression"
	FaultValidDelta      FaultMode = "valid-delta"
)

// FaultControllerConfig configures the S4(e) TLS 1.3 fault-injection controller.
type FaultControllerConfig struct {
	ListenAddr   string
	ControllerID string
	DBPath       string
	PepperPath   string
	TLSCertPath  string
	TLSKeyPath   string
	TriggerFile  string
	ReadyFile    string
	DoneFile     string
	FaultMode    FaultMode
}

type faultNetmapStreamer struct {
	repo        store.Repository
	peerPubKey  [controlproto.WireGuardPublicKeySize]byte
	faultMode   FaultMode
	triggerFile string
	doneFile    string
	done        atomic.Bool
}

func (s *faultNetmapStreamer) StreamNetmap(
	ctx context.Context,
	session *transport.AuthenticatedSession,
	_ *controlv1.SubscribeNetmapRequest,
	sender *transport.SubscriberSender,
) error {
	if s.done.Load() {
		return status.Error(codes.Unavailable, "fault already injected")
	}
	netID, err := store.ParseID(session.NetworkID)
	if err != nil {
		return status.Error(codes.InvalidArgument, "invalid network_id")
	}
	nodeID, err := store.ParseID(session.NodeID)
	if err != nil {
		return status.Error(codes.InvalidArgument, "invalid node_id")
	}
	nodeRec, err := s.repo.GetNode(ctx, netID, nodeID)
	if err != nil {
		return status.Error(codes.NotFound, "node not found")
	}

	now := time.Now().UTC()
	snapEnv, err := buildFaultInitialSnapshot(nodeRec, faultSyntheticPeerID, s.peerPubKey, now)
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	snapEnv.ProtocolMinor = session.SelectedVersion.Minor
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(snapEnv, snapEnv.ProtocolMinor); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := sender.Send(snapEnv); err != nil {
		return err
	}

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, statErr := os.Stat(filepath.Clean(s.triggerFile)); statErr == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}

	deltaEnv, err := buildFaultDelta(session.NetworkID, session.NodeID, faultSyntheticPeerID, s.faultMode, time.Now().UTC())
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	deltaEnv.ProtocolMinor = session.SelectedVersion.Minor
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(deltaEnv, deltaEnv.ProtocolMinor); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := sender.Send(deltaEnv); err != nil {
		return err
	}
	s.done.Store(true)
	if s.doneFile != "" {
		// #nosec G304 -- lab harness writes run-scoped completion marker.
		_ = os.WriteFile(filepath.Clean(s.doneFile), []byte(string(s.faultMode)+"\n"), 0o600)
	}
	<-ctx.Done()
	return ctx.Err()
}

func buildFaultInitialSnapshot(
	nodeRec *store.NodeRecord,
	peerID string,
	peerPubKey [controlproto.WireGuardPublicKeySize]byte,
	now time.Time,
) (*controlv1.NetmapEnvelope, error) {
	if nodeRec == nil {
		return nil, errors.New("nil node record")
	}
	nowUnix := now.Unix()
	if nodeRec.ActiveKey.ExpiresAt <= nowUnix+600 {
		return nil, errors.New("node key too close to expiry")
	}
	leaseExp := nowUnix + 3600
	if maxExp := nodeRec.ActiveKey.ExpiresAt - 300; leaseExp > maxExp {
		leaseExp = maxExp
	}
	v4 := netip.AddrFrom4(nodeRec.Allocation.IPv4).String() + "/32"
	v6 := netip.AddrFrom16(nodeRec.Allocation.IPv6).String() + "/128"

	return &controlv1.NetmapEnvelope{
		ProtocolMajor:     controlproto.SupportedProtocolMajor,
		ProtocolMinor:     controlproto.SupportedProtocolMinor,
		NetworkId:         nodeRec.Node.NetworkID.String(),
		RecipientNodeId:   nodeRec.Node.NodeID.String(),
		HistoryEpoch:      1,
		Seq:               1,
		BaseSeq:           0,
		PolicyRevision:    faultSnapshotPolicyRevision,
		GeneratedUnixNs:   now.UnixNano(),
		LeaseIssuedUnixS:  nowUnix,
		LeaseExpiresUnixS: leaseExp,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              nodeRec.Node.NodeID.String(),
					NetworkId:           nodeRec.Node.NetworkID.String(),
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       append([]byte(nil), nodeRec.ActiveKey.NodePubKey[:]...),
					Addresses:           []string{v4, v6},
					NodeKeyExpiresUnixS: nodeRec.ActiveKey.ExpiresAt,
				},
				Peers: []*controlv1.PeerView{
					{
						NodeId:              peerID,
						NodePublicKey:       append([]byte(nil), peerPubKey[:]...),
						AllowedIps:          []string{faultSyntheticPeerV4, faultSyntheticPeerV6},
						LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
						NodeKeyExpiresUnixS: nowUnix + 30*24*3600,
						MayInitiateEcho:     true,
					},
				},
			},
		},
	}, nil
}

func buildFaultDelta(networkID, recipientID, peerID string, mode FaultMode, now time.Time) (*controlv1.NetmapEnvelope, error) {
	var rev uint64
	switch mode {
	case FaultSameRevConflict:
		rev = faultSnapshotPolicyRevision
	case FaultRevRegression:
		rev = faultSnapshotPolicyRevision - 1
	case FaultValidDelta:
		rev = faultSnapshotPolicyRevision + 1
	default:
		return nil, fmt.Errorf("unsupported fault mode %q", mode)
	}
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:   controlproto.SupportedProtocolMajor,
		ProtocolMinor:   controlproto.SupportedProtocolMinor,
		NetworkId:       networkID,
		RecipientNodeId: recipientID,
		HistoryEpoch:    1,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  rev,
		GeneratedUnixNs: now.UnixNano(),
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RemovePeerIds: []string{peerID},
			},
		},
	}, nil
}

func generateSyntheticX25519PubKey() ([controlproto.WireGuardPublicKeySize]byte, error) {
	var pub [controlproto.WireGuardPublicKeySize]byte
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return pub, err
	}
	copy(pub[:], priv.PublicKey().Bytes())
	return pub, nil
}

func loadPepperSecret(path string) (pepper.Secret, error) {
	// #nosec G304 -- lab harness reads run-scoped temporary pepper file.
	raw, err := os.ReadFile(filepath.Clean(path))
	defer clear(raw)
	if err != nil {
		return pepper.Secret{}, fmt.Errorf("read pepper file: %w", err)
	}
	if len(raw) != pepper.Size {
		return pepper.Secret{}, fmt.Errorf("invalid pepper size %d", len(raw))
	}
	var fixed [pepper.Size]byte
	defer clear(fixed[:])
	copy(fixed[:], raw)
	return pepper.FromBytes(fixed), nil
}

func runFaultController(ctx context.Context, cfg FaultControllerConfig) error {
	if cfg.ListenAddr == "" || cfg.ControllerID == "" || cfg.DBPath == "" ||
		cfg.PepperPath == "" || cfg.TLSCertPath == "" || cfg.TLSKeyPath == "" ||
		cfg.TriggerFile == "" {
		return errors.New("fault-controller requires listen, controller-id, db, pepper-file, tls-cert, tls-key, and trigger-file")
	}
	switch cfg.FaultMode {
	case FaultSameRevConflict, FaultRevRegression, FaultValidDelta:
	default:
		return fmt.Errorf("invalid fault-mode %q", cfg.FaultMode)
	}

	pep, err := loadPepperSecret(cfg.PepperPath)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Clean(cfg.TLSCertPath), filepath.Clean(cfg.TLSKeyPath))
	if err != nil {
		return fmt.Errorf("load TLS keypair: %w", err)
	}
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: cfg.DBPath})
	if err != nil {
		return fmt.Errorf("open controller db: %w", err)
	}
	defer func() { _ = repo.Close() }()

	chHandler, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: cfg.ControllerID,
		Repo:         repo,
		Pepper:       pep,
		MonoNow:      time.Now,
		WallNow:      func() time.Time { return time.Now().UTC() },
		AllocateIPs:  ipam.AllocateLowestFree,
	})
	if err != nil {
		return fmt.Errorf("create challenge handler: %w", err)
	}
	peerPub, err := generateSyntheticX25519PubKey()
	if err != nil {
		return fmt.Errorf("generate peer key: %w", err)
	}

	adm := transport.NewAdmissionController(nil)
	reg := transport.NewStreamRegistry(controlproto.MaxControllerStreams, adm)
	streamer := &faultNetmapStreamer{
		repo:        repo,
		peerPubKey:  peerPub,
		faultMode:   cfg.FaultMode,
		triggerFile: cfg.TriggerFile,
		doneFile:    cfg.DoneFile,
	}

	srv, err := transport.NewServer(transport.ServerConfig{
		Certificates:      []tls.Certificate{cert},
		Admission:         adm,
		Registry:          reg,
		ChallengeHandler:  chHandler,
		NetmapStreamer:    streamer,
		RESTHandler:       httpapi.NewHandler(),
		SourceAttribution: transport.SourceAttributionDirectTCP,
	})
	if err != nil {
		return fmt.Errorf("create transport server: %w", err)
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, ln)
	}()

	if cfg.ReadyFile != "" {
		// #nosec G304 -- lab harness writes run-scoped readiness sentinel.
		if err := os.WriteFile(filepath.Clean(cfg.ReadyFile), []byte("ready\n"), 0o600); err != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			shutErr := srv.Shutdown(shutCtx)
			serveErr := <-serveDone
			return errors.Join(fmt.Errorf("write ready file: %w", err), shutErr, serveErr)
		}
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutErr := srv.Shutdown(shutCtx)
		serveErr := <-serveDone
		if serveErr != nil && !errors.Is(serveErr, context.Canceled) {
			return errors.Join(serveErr, shutErr)
		}
		return shutErr
	case err := <-serveDone:
		return err
	}
}

// initDB creates and migrates an empty controller database so admin commands
// can run before any controller daemon exists in a lab sub-scenario.
func initDB(ctx context.Context, path string) error {
	if path == "" {
		return errors.New("init-db requires -db")
	}
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: path})
	if err != nil {
		return fmt.Errorf("init controller db: %w", err)
	}
	return repo.Close()
}
