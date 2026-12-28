package sqlite_test

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestSQLite_AuditFaultMatrixAfterReopen(t *testing.T) {
	ctx := t.Context()
	const now int64 = 1700000100
	installation, network := mustID(t), mustID(t)
	credential, grant := mustID(t), mustID(t)
	token, pepper := randBytes32(t), randBytes32(t)
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token[:])
	if err != nil {
		t.Fatal(err)
	}
	createNetwork := func(s *sqlite.Store) error {
		_, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID: network, Name: "matrix", IPv4Prefix: "100.64.20.0/24",
			IPv6ULAPrefix: "fd12:3456:20::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
			Audit: testAudit("network.create", "network", &network, now),
		})
		return err
	}
	createCredential := func(s *sqlite.Store) error {
		_, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
			CredentialID: credential, NetworkID: network, VerifierVersion: 1, Salt: salt,
			LookupTag: tag, Verifier: verifier, CreatedAt: now, ExpiresAt: now + 3600,
			CreatedBy: "test", Audit: testAudit("preauthkey.create", "preauth_credential", &credential, now),
		})
		return err
	}
	type mutation func(*sqlite.Store) error
	audit := []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultCommit}
	policy := []sqlite.FaultStep{sqlite.FaultRevisionBump, sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit}
	run := func(name string, steps []sqlite.FaultStep, prepare func(*testing.T, *sqlite.Store) mutation) {
		t.Run(name, func(t *testing.T) {
			cfg := sqlite.Config{Path: filepath.Join(t.TempDir(), "matrix.db")}
			open := func(t *testing.T) *sqlite.Store {
				t.Helper()
				s, err := sqlite.Open(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open(t)
			defer func() { _ = s.Close() }()
			apply := prepare(t, s)
			before := enrollmentState(t, s)
			for _, step := range steps {
				if !t.Run(string(step), func(t *testing.T) {
					s.SetFaultHookForTesting(step)
					if err := apply(s); !errors.Is(err, store.ErrStorage) {
						t.Errorf("expected injected storage failure, got %v", err)
					}
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					s = open(t)
					if !reflect.DeepEqual(before, enrollmentState(t, s)) {
						t.Error("application rows changed after rollback and reopen")
					}
				}) {
					return
				}
			}
			if err := apply(s); err != nil {
				t.Fatalf("without injection: %v", err)
			}
		})
	}
	withNetwork := func(t *testing.T, s *sqlite.Store) {
		t.Helper()
		if err := createNetwork(s); err != nil {
			t.Fatal(err)
		}
	}
	node := func(t *testing.T, s *sqlite.Store, name string, serial byte) store.ID {
		t.Helper()
		tok := createNodeNameTestCredential(t, s, network, now)
		result, err := s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, network, tok, name, serial, now+1))
		if err != nil {
			t.Fatal(err)
		}
		return result.Node.Node.NodeID
	}
	run("BootstrapInstallation", audit, func(*testing.T, *sqlite.Store) mutation {
		return func(s *sqlite.Store) error {
			_, err := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
				InstallationID: installation, BootstrappedAt: now,
				Audit: testAudit(store.AuditActionSystemBootstrap, "installation", &installation, now),
			})
			return err
		}
	})
	run("CreateNetwork", audit, func(*testing.T, *sqlite.Store) mutation { return createNetwork })
	run("UpdateNetwork", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		return func(s *sqlite.Store) error {
			_, err := s.UpdateNetwork(ctx, store.UpdateNetworkParams{
				NetworkID: network, Name: "updated", IPv4Prefix: "100.64.21.0/24", NodeKeyLifetimeS: 7200,
				NowUnix: now + 1, Audit: testAudit("network.update", "network", &network, now+1),
			})
			return err
		}
	})
	run("DeleteNetwork", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		return func(s *sqlite.Store) error {
			return s.DeleteNetwork(ctx, store.DeleteNetworkParams{
				NetworkID: network, Audit: testAudit("network.delete", "network", &network, now+1),
			})
		}
	})
	run("CreatePreAuthCredential", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		return createCredential
	})
	run("RevokePreAuthCredential", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		if err := createCredential(s); err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
				NetworkID: network, CredentialID: credential, RevokedAt: now + 1,
				Audit: testAudit("preauthkey.revoke", "preauth_credential", &credential, now+1),
			})
			return err
		}
	})
	run("EnrollNode", policy, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		tok := createNodeNameTestCredential(t, s, network, now)
		params := makeNodeNameEnrollmentParams(t, network, tok, "new-node", 1, now+1)
		return func(s *sqlite.Store) error {
			_, err := s.EnrollNode(ctx, params)
			return err
		}
	})
	run("RenameNode", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		id := node(t, s, "original", 1)
		return func(s *sqlite.Store) error {
			_, err := s.RenameNode(ctx, store.RenameNodeParams{
				NetworkID: network, NodeID: id, Name: "renamed", NowUnix: now + 2,
				Audit: testAudit("node.rename", "node", &id, now+2),
			})
			return err
		}
	})
	run("SetNodeEndpoint", policy, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		id := node(t, s, "endpoint", 1)
		return func(s *sqlite.Store) error {
			_, err := s.SetNodeEndpoint(ctx, store.SetNodeEndpointParams{
				NetworkID: network, NodeID: id, Endpoint: "192.0.2.1:51820", NowUnix: now + 2,
				Audit: testAudit("node.endpoint.update", "node", &id, now+2),
			})
			return err
		}
	})
	run("SetNodeDiscoKey", policy, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		id := node(t, s, "disco", 1)
		params := discoParams(network, id, randBytes32(t), now+2)
		return func(s *sqlite.Store) error {
			_, err := s.SetNodeDiscoKey(ctx, params)
			return err
		}
	})
	run("TransitionNodeState", policy, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		id := node(t, s, "active", 1)
		return func(s *sqlite.Store) error {
			_, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
				NetworkID: network, NodeID: id, ToState: store.NodeStateDisabled, NowUnix: now + 2,
				Audit: testAudit("node.disable", "node", &id, now+2),
			})
			return err
		}
	})
	tagID := mustID(t)
	createTag := func(s *sqlite.Store) error {
		_, err := s.CreateTag(ctx, store.CreateTagParams{TagID: tagID, NetworkID: network, Name: "web", NowUnix: now, Audit: testAudit("tag.create", "tag", &tagID, now)})
		return err
	}
	withTag := func(t *testing.T, s *sqlite.Store) {
		t.Helper()
		withNetwork(t, s)
		if err := createTag(s); err != nil {
			t.Fatal(err)
		}
	}
	run("CreateTag", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		return createTag
	})
	run("RenameTag", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withTag(t, s)
		return func(s *sqlite.Store) error {
			_, err := s.RenameTag(ctx, store.RenameTagParams{TagID: tagID, NetworkID: network, Name: "front", NowUnix: now + 1, Audit: testAudit("tag.rename", "tag", &tagID, now+1)})
			return err
		}
	})
	run("DeleteTag", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withTag(t, s)
		return func(s *sqlite.Store) error {
			return s.DeleteTag(ctx, store.DeleteTagParams{TagID: tagID, NetworkID: network, NowUnix: now + 1, Audit: testAudit("tag.delete", "tag", &tagID, now+1)})
		}
	})
	run("CreateTaggedPreAuthCredential", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withTag(t, s)
		return func(s *sqlite.Store) error {
			_, _, err := createTaggedCredential(t, s, network, now, tagID)
			return err
		}
	})
	run("EnrollTaggedNode", policy, func(t *testing.T, s *sqlite.Store) mutation {
		withTag(t, s)
		_, tok, err := createTaggedCredential(t, s, network, now, tagID)
		if err != nil {
			t.Fatal(err)
		}
		params := makeNodeNameEnrollmentParams(t, network, tok, "tagged", 1, now+1)
		return func(s *sqlite.Store) error {
			_, err := s.EnrollNode(ctx, params)
			return err
		}
	})
	run("SetNodeTags", append([]sqlite.FaultStep{sqlite.FaultNodeTags}, policy...), func(t *testing.T, s *sqlite.Store) mutation {
		withTag(t, s)
		id, user := node(t, s, "owned", 1), addUser(t, s, "alice")
		if _, err := s.SetNodeOwner(ctx, store.SetNodeOwnerParams{NetworkID: network, NodeID: id, UserID: user, NowUnix: now + 2, Audit: testAudit("node.owner.set", "node", &id, now+2)}); err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.SetNodeTags(ctx, store.SetNodeTagsParams{NetworkID: network, NodeID: id, TagIDs: []store.ID{tagID}, NowUnix: now + 3, Audit: testAudit("node.tags.set", "node", &id, now+3)})
			return err
		}
	})
	run("SetNodeOwner", policy, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		id, user := node(t, s, "free", 1), addUser(t, s, "alice")
		return func(s *sqlite.Store) error {
			_, err := s.SetNodeOwner(ctx, store.SetNodeOwnerParams{NetworkID: network, NodeID: id, UserID: user, NowUnix: now + 3, Audit: testAudit("node.owner.set", "node", &id, now+3)})
			return err
		}
	})
	run("ExpireNodes", policy, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		node(t, s, "old", 1)
		return func(s *sqlite.Store) error {
			_, err := s.ExpireNodes(ctx, now+90000, 10)
			return err
		}
	})
	for _, name := range []string{"CreateEchoGrant", "DeleteEchoGrant"} {
		run(name, policy, func(t *testing.T, s *sqlite.Store) mutation {
			withNetwork(t, s)
			a, b := node(t, s, "source", 1), node(t, s, "destination", 2)
			create := func(s *sqlite.Store) error {
				_, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
					NetworkID: network, GrantID: grant, SourceNodeID: a, DestNodeID: b,
					CreatedAt: now + 2, CreatedBy: "test", Audit: testAudit("grant.create", "echo_grant", &grant, now+2),
				})
				return err
			}
			if name == "CreateEchoGrant" {
				return create
			}
			if err := create(s); err != nil {
				t.Fatal(err)
			}
			return func(s *sqlite.Store) error {
				return s.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
					NetworkID: network, SourceNodeID: a, DestNodeID: b, NowUnix: now + 3,
					Audit: testAudit("grant.delete", "echo_grant", &grant, now+3),
				})
			}
		})
	}
	run("PruneAuditEvents", audit, func(t *testing.T, s *sqlite.Store) mutation {
		withNetwork(t, s)
		return func(s *sqlite.Store) error {
			_, err := s.PruneAuditEvents(ctx, store.PruneAuditParams{
				CutoffUnix: now + 1, Limit: 1, Audit: testAudit("audit.prune", "audit", nil, now+2),
			})
			return err
		}
	})
}
