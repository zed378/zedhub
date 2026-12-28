package sqlite_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// AB-01, AB-15, AB-21: denial must preserve credentials, membership and publication,
// including when the lookup tag matches but the stored verifier does not (ADR-061).
func TestAB01_EnrollmentDenialsPreserveAllState(t *testing.T) {
	for _, name := range []string{
		"expired", "revoked", "wrong-network", "wrong-token", "wrong-pepper",
		"altered-salt", "altered-verifier", "approval-required", "consumed",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, netID, now := openNodeNameTestStore(t)
			token := randBytes32(t)
			pepper := [32]byte{1, 2, 3, 4}
			salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token[:])
			if err != nil {
				t.Fatalf("verifier material: %v", err)
			}
			if name == "altered-salt" {
				salt[0] ^= 1
			}
			if name == "altered-verifier" {
				verifier[0] ^= 1
			}
			credID := mustID(t)
			_, err = s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
				CredentialID: credID, NetworkID: netID, VerifierVersion: 1,
				Salt: salt, LookupTag: tag, Verifier: verifier,
				CreatedAt: now, ExpiresAt: now + 3600, CreatedBy: "test",
				Audit: testAudit("preauth_key.create", "preauth_credential", &credID, now),
			})
			if err != nil {
				t.Fatalf("create credential: %v", err)
			}
			params := makeNodeNameEnrollmentParams(t, netID, token[:], "denied-node", 1, now+1)
			want := store.ErrInvalidCredential
			switch name {
			case "expired":
				params.NowUnix = now + 3600
				want = store.ErrCredentialExpired
			case "revoked":
				_, err = s.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
					NetworkID: netID, CredentialID: credID, RevokedAt: now,
					Audit: testAudit("preauth_key.revoke", "preauth_credential", &credID, now),
				})
				want = store.ErrCredentialRevoked
			case "wrong-network":
				params.NetworkID = mustID(t)
				_, err = s.CreateNetwork(ctx, store.CreateNetworkParams{
					NetworkID: params.NetworkID, Name: "other-network", IPv4Prefix: "100.64.21.0/24",
					IPv6ULAPrefix: "fd12:3456:0021::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
					Audit: testAudit("network.create", "network", &params.NetworkID, now),
				})
			case "wrong-token":
				params.PresentedToken = append([]byte(nil), token[:]...)
				params.PresentedToken[0] ^= 1
			case "wrong-pepper":
				params.Pepper[0] ^= 1
			case "approval-required":
				// P1 administration refuses enabling approval. Seed the persisted flag
				// to check enrollment also fails closed for existing state (ADR-061).
				_, err = s.RawDBForTesting().ExecContext(ctx,
					"UPDATE networks SET require_approval = 1 WHERE network_id = ?", netID[:])
				want = store.ErrApprovalUnsupported
			case "consumed":
				_, err = s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, netID, token[:], "permitted-node", 2, now+1))
				want = store.ErrCredentialConsumed
			}
			if err != nil {
				t.Fatalf("prepare denial: %v", err)
			}
			before := enrollmentState(t, s)
			result, err := s.EnrollNode(ctx, params)
			if !errors.Is(err, want) || result != nil {
				t.Fatalf("denied enrollment: err=%v result-present=%t, want %v and no result", err, result != nil, want)
			}
			if bytes.Contains([]byte(err.Error()), token[:]) {
				t.Fatal("denial error disclosed synthetic token")
			}
			if !reflect.DeepEqual(before, enrollmentState(t, s)) {
				t.Fatal("denied enrollment mutated persistent state")
			}
		})
	}
}

// AB-01, AB-13: a committed retry cannot resurrect terminal membership (ADR-032).
func TestAB13_RetryRejectsInactiveMembershipWithoutMutation(t *testing.T) {
	for _, state := range []store.NodeState{store.NodeStateDisabled, store.NodeStateExpired, store.NodeStateRemoved} {
		t.Run(string(state), func(t *testing.T) {
			ctx := context.Background()
			s, netID, now := openNodeNameTestStore(t)
			token := createNodeNameTestCredential(t, s, netID, now)
			params := makeNodeNameEnrollmentParams(t, netID, token, "retry-node", 1, now+1)
			result, err := s.EnrollNode(ctx, params)
			if err != nil {
				t.Fatalf("permitted enrollment: %v", err)
			}
			_, err = s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
				NetworkID: netID, NodeID: result.Node.Node.NodeID, ToState: state, NowUnix: now + 2,
				Audit: testAudit(stateAction[state], "node", &result.Node.Node.NodeID, now+2),
			})
			if err != nil {
				t.Fatalf("transition node: %v", err)
			}
			before := enrollmentState(t, s)
			params.NowUnix = now + 3
			result, err = s.EnrollNode(ctx, params)
			if !errors.Is(err, store.ErrInvalidTransition) || result != nil {
				t.Fatalf("inactive retry: err=%v result-present=%t", err, result != nil)
			}
			if !reflect.DeepEqual(before, enrollmentState(t, s)) {
				t.Fatal("rejected retry mutated persistent state")
			}
		})
	}
}

// AB-22: inspect live WAL/SHM and the checkpointed database for the raw token
// and external pepper; neither belongs to SQLite storage (ADR-061, ADR-076).
func TestAB22_DatabaseFilesExcludeRawEnrollmentSecrets(t *testing.T) {
	ctx := context.Background()
	s, netID, now := openNodeNameTestStore(t)
	token := createNodeNameTestCredential(t, s, netID, now)
	params := makeNodeNameEnrollmentParams(t, netID, token, "storage-node", 1, now+1)
	if _, err := s.EnrollNode(ctx, params); err != nil {
		t.Fatalf("permitted enrollment: %v", err)
	}
	var seq int
	var name, path string
	if err := s.RawDBForTesting().QueryRowContext(ctx, "PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
		t.Fatalf("locate database: %v", err)
	}
	checkFile := func(path string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("cannot inspect database artifact")
		}
		for _, secret := range [][]byte{token, params.Pepper[:]} {
			if bytes.Contains(data, secret) || bytes.Contains(data, []byte(hex.EncodeToString(secret))) {
				t.Fatal("database artifact contains synthetic raw secret")
			}
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		checkFile(path + suffix)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("checkpoint database: %v", err)
	}
	checkFile(path)
}

func enrollmentState(t *testing.T, s *sqlite.Store) [][][]any {
	t.Helper()
	// Capture every application row, not just row counts, so an unauthorized
	// credential consumption or policy revision increment cannot hide (AB-01/15).
	var snapshot [][][]any
	for _, table := range []string{
		"networks", "nodes", "node_public_keys", "address_allocations", "preauth_credentials",
		"enrollment_retry_bindings", "audit_events", "netmap_outbox", "echo_grants", "installation",
		"history_epoch", "node_address_reservations",
		"tags", "node_tags", "preauth_credential_tags", "relay_revocations",
	} {
		rows, err := s.RawDBForTesting().QueryContext(context.Background(), "SELECT * FROM "+table+" ORDER BY rowid")
		if err != nil {
			t.Fatalf("read state table: %v", err)
		}
		columns, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			t.Fatalf("state columns: %v", err)
		}
		var records [][]any
		for rows.Next() {
			record := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for i := range record {
				pointers[i] = &record[i]
			}
			if err := rows.Scan(pointers...); err != nil {
				_ = rows.Close()
				t.Fatalf("scan state: %v", err)
			}
			records = append(records, record)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatalf("iterate state: %v", err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close state rows: %v", err)
		}
		snapshot = append(snapshot, records)
	}
	return snapshot
}
