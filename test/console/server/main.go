// Command server runs a controller with synthetic accounts for the browser tests
// of the console (P4-02). It listens on loopback only, keeps everything in a
// temporary folder, and has a clock that a test can move. It is never shipped.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/joincode"
)

type lab struct {
	repo    *sqlite.Store
	hasher  *password.Hasher
	pepper  [pepper.Size]byte
	nets    map[string]store.ID
	offset  atomic.Int64 // seconds
	counter atomic.Int64
	log     lockedBuffer

	mu       sync.Mutex
	machines map[string][32]byte
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// The test runner holds the other end of stdin, so the server never
	// outlives it, even if the runner is killed.
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		stop()
	}()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "console test server:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) (err error) {
	dir, err := os.MkdirTemp("", "zedhub-console-test-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(dir, "controller.db")})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, repo.Close()) }()
	hasher, err := password.New()
	if err != nil {
		return err
	}
	l := &lab{repo: repo, hasher: hasher, nets: map[string]store.ID{}, machines: map[string][32]byte{}}
	var totpKey [pepper.Size]byte
	if _, err := rand.Read(l.pepper[:]); err != nil {
		return err
	}
	if _, err := rand.Read(totpKey[:]); err != nil {
		return err
	}
	for i, name := range []string{"open", "gated"} {
		if err := l.addNetwork(ctx, name, i, name == "gated"); err != nil {
			return err
		}
	}
	controllerID, err := store.NewID()
	if err != nil {
		return err
	}
	cert, err := certificate()
	if err != nil {
		return err
	}
	addr, port, err := freeAddr()
	if err != nil {
		return err
	}
	origin := "https://localhost:" + port

	control, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(l.control), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(control) }()
	defer func() { _ = server.Close() }()

	ready, err := json.Marshal(map[string]string{"origin": origin, "control": "http://" + control.Addr().String()})
	if err != nil {
		return err
	}
	fmt.Println(string(ready))

	return serve.Run(ctx, serve.Config{
		ControllerID: controllerID.String(),
		Repo:         repo,
		Pepper:       pepper.FromBytes(l.pepper),
		Certificates: []tls.Certificate{cert},
		ListenAddr:   addr,
		Now:          l.now,
		MonoNow:      func() time.Time { return time.Now().Add(time.Duration(l.offset.Load()) * time.Second) },
		Accounts:     &serve.AccountsConfig{TOTPKey: pepper.FromBytes(totpKey), PublicOrigin: origin},
		Stderr:       &l.log,
	})
}

func (l *lab) now() time.Time {
	return time.Now().UTC().Add(time.Duration(l.offset.Load()) * time.Second)
}

func (l *lab) audit(action, target string, id *store.ID) store.AuditInput {
	return store.AuditInput{Actor: "console-test", Action: action, TargetType: target, TargetID: id, Outcome: "success", OccurredAt: l.now().Unix()}
}

func (l *lab) addNetwork(ctx context.Context, name string, i int, approval bool) error {
	id, err := store.NewID()
	if err != nil {
		return err
	}
	_, err = l.repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: id, Name: name, IPv4Prefix: fmt.Sprintf("100.%d.0.0/16", 64+i), IPv6ULAPrefix: fmt.Sprintf("fd00:%d::/48", 64+i),
		RequireApproval: approval, NodeKeyLifetimeS: store.DefaultNodeKeyLifetimeSeconds, NowUnix: l.now().Unix(), Audit: l.audit(store.AuditActionNetworkCreate, "network", &id),
	})
	l.nets[name] = id
	return err
}

type command struct {
	Op      string `json:"op"`
	Seconds int64  `json:"seconds"`
	Roles   []struct {
		Role    string `json:"role"`
		Network string `json:"network"`
	} `json:"roles"`
	Network       string   `json:"network"`
	Name          string   `json:"name"`
	SameMachineAs string   `json:"sameMachineAs"`
	UserID        string   `json:"userId"`
	RequestID     string   `json:"requestId"`
	NodeID        string   `json:"nodeId"`
	Prefixes      []string `json:"prefixes"`
	Exit          bool     `json:"exit"`
	Markers       []string `json:"markers"`
}

func (l *lab) control(w http.ResponseWriter, r *http.Request) {
	var c command
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&c); err != nil {
		http.Error(w, "bad command", http.StatusBadRequest)
		return
	}
	out, err := l.do(r.Context(), c)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (l *lab) do(ctx context.Context, c command) (any, error) {
	switch c.Op {
	case "now":
		return map[string]int64{"unix": l.now().Unix()}, nil
	case "advance":
		l.offset.Add(c.Seconds)
		return map[string]int64{"unix": l.now().Unix()}, nil
	case "account":
		return l.addAccount(ctx, c)
	case "device":
		return l.addDevice(ctx, c)
	case "dropRoles":
		return struct{}{}, l.dropRoles(ctx, c.UserID)
	case "request":
		return l.request(ctx, c)
	case "offer":
		return struct{}{}, l.offer(ctx, c)
	case "leaks":
		return l.leaks(ctx, c.Markers)
	default:
		return nil, fmt.Errorf("unknown command")
	}
}

func (l *lab) addAccount(ctx context.Context, c command) (any, error) {
	id, err := store.NewID()
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	phrase := base64.RawURLEncoding.EncodeToString(raw)
	hash, err := l.hasher.Hash(ctx, []byte(phrase))
	if err != nil {
		return nil, err
	}
	var grants []store.RoleGrant
	for _, r := range c.Roles {
		g := store.RoleGrant{Role: store.Role(r.Role)}
		if r.Network != "" {
			net, ok := l.nets[r.Network]
			if !ok {
				return nil, fmt.Errorf("unknown network")
			}
			g.NetworkID = &net
		}
		grants = append(grants, g)
	}
	name := fmt.Sprintf("person-%d", l.counter.Add(1))
	if _, err := l.repo.CreateUser(ctx, store.CreateUserParams{
		UserID: id, Username: name, DisplayName: c.Name, PasswordHash: hash, Grants: grants, NowUnix: l.now().Unix(),
		Audit: l.audit(store.AuditActionUserCreate, "user", &id),
	}); err != nil {
		return nil, err
	}
	return map[string]string{"userId": id.String(), "username": name, "password": phrase}, nil
}

func (l *lab) addDevice(ctx context.Context, c command) (any, error) {
	net, ok := l.nets[c.Network]
	if !ok {
		return nil, fmt.Errorf("unknown network")
	}
	id, err := store.NewID()
	if err != nil {
		return nil, err
	}
	code, err := joincode.New()
	if err != nil {
		return nil, err
	}
	// Random bytes stand in for public keys: nothing here opens a tunnel.
	var machine, nodeKey [32]byte
	if _, err := rand.Read(nodeKey[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(machine[:]); err != nil {
		return nil, err
	}
	l.mu.Lock()
	if known, ok := l.machines[c.SameMachineAs]; ok {
		machine = known
	}
	l.machines[id.String()] = machine
	l.mu.Unlock()
	mac := joincode.MAC(l.pepper, code)
	if _, err := l.repo.CreateJoinRequest(ctx, store.CreateJoinRequestParams{
		RequestID: id, NetworkID: net, MachinePubKey: machine, NodePubKey: nodeKey, ClientOpID: id[:],
		SuggestedName: c.Name, CodeHMAC: &mac, NowUnix: l.now().Unix(), Audit: l.audit(store.AuditActionJoinCreate, "join_request", &id),
	}); err != nil {
		return nil, err
	}
	return map[string]string{
		"requestId": id.String(), "networkId": net.String(), "code": code, "fingerprint": joincode.Fingerprint(machine),
	}, nil
}

func (l *lab) dropRoles(ctx context.Context, userID string) error {
	for _, net := range l.nets {
		page, err := l.repo.ListRoleBindings(ctx, &net, store.PageRequest{Limit: 200})
		if err != nil {
			return err
		}
		for _, b := range page.Items {
			if b.UserID.String() != userID {
				continue
			}
			if err := l.repo.RevokeRole(ctx, store.RevokeRoleParams{
				BindingID: b.BindingID, NowUnix: l.now().Unix(), Audit: l.audit(store.AuditActionRoleRevoke, "role_binding", &b.BindingID),
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// request tells what the controller stores about a device.
func (l *lab) request(ctx context.Context, c command) (any, error) {
	id, err := store.ParseID(c.RequestID)
	if err != nil {
		return nil, err
	}
	net, ok := l.nets[c.Network]
	if !ok {
		return nil, fmt.Errorf("unknown network")
	}
	jr, err := l.repo.GetJoinRequest(ctx, net, id)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"state": string(jr.State), "node": false}
	if _, err := l.repo.GetNode(ctx, net, id); err == nil {
		out["node"] = true
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return out, nil
}

// offer sets what a device advertises, as the control protocol would do.
func (l *lab) offer(ctx context.Context, c command) error {
	node, err := store.ParseID(c.NodeID)
	if err != nil {
		return err
	}
	net, ok := l.nets[c.Network]
	if !ok {
		return fmt.Errorf("unknown network")
	}
	prefixes := make([]netip.Prefix, 0, len(c.Prefixes))
	for _, p := range c.Prefixes {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return err
		}
		prefixes = append(prefixes, prefix)
	}
	if n, err := l.repo.SetAdvertisedRoutes(ctx, net, node, prefixes, l.now().Unix()); err != nil {
		return err
	} else if n != len(prefixes) {
		return fmt.Errorf("a prefix was not accepted")
	}
	return l.repo.SetExitOffer(ctx, net, node, c.Exit, false, l.now().Unix())
}

// leaks returns the positions of the markers that appear in the operational log
// or in an audit event. It never returns the text around them (AB-21).
func (l *lab) leaks(ctx context.Context, markers []string) (any, error) {
	text := l.log.String()
	page, err := l.repo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 200})
	if err != nil {
		return nil, err
	}
	events, err := json.Marshal(page.Items)
	if err != nil {
		return nil, err
	}
	text += string(events)
	found := []int{}
	for i, m := range markers {
		if m == "" || strings.Contains(text, m) {
			found = append(found, i)
		}
	}
	return map[string]any{"found": found, "bytes": len(text)}, nil
}

func certificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	// Firefox refuses two certificates of one issuer with the same number.
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "zedhub-console-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// freeAddr finds a port before the controller starts, because the controller
// takes an address and not a listener. The range is below the one from which
// the system gives ports to other programs, so that none takes it in between.
func freeAddr() (addr, port string, err error) {
	for range 20 {
		n, err := rand.Int(rand.Reader, big.NewInt(12_000))
		if err != nil {
			return "", "", err
		}
		port = strconv.FormatInt(20_000+n.Int64(), 10)
		addr = net.JoinHostPort("127.0.0.1", port)
		probe, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		return addr, port, probe.Close()
	}
	return "", "", errors.New("no free port")
}
