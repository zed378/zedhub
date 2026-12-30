package sqlite_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type rollbackCase struct {
	name, table string
	prepare     func(*policyNet) func() error
}

func TestSQLite_RollbackMatrixAfterReopen(t *testing.T) {
	ctx := t.Context()
	actor := mustID(t)
	const now = t0 + 30
	const prefix = "192.0.2.0/24"
	subnet := func(p *policyNet, approved bool) store.ID {
		p.t.Helper()
		if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes(prefix), t0+1); err != nil {
			p.t.Fatal(err)
		}
		if approved {
			return p.approveRoute(actor, p.a, prefix).RouteID
		}
		return findRoute(p.t, p.s, p.net, p.a, prefix).RouteID
	}
	exit := func(p *policyNet, approved bool) store.ID {
		p.t.Helper()
		p.offerExit(p.a, true, false, t0+1)
		if approved {
			if err := p.approveExit(p.a, 4, t0+2); err != nil {
				p.t.Fatal(err)
			}
		}
		return p.exit(p.a, 4).RouteID
	}

	// Keep the inputs fixed, but use p.s at call time because reopen replaces it.
	cases := []rollbackCase{
		// TestSQLite_AuditFaultMatrixAfterReopen covers disable, expire and remove.
		{"TransitionNodeState/enable", "nodes", func(p *policyNet) func() error {
			if err := p.move(p.a, store.NodeStateDisabled); err != nil {
				p.t.Fatal(err)
			}
			return func() error { return p.move(p.a, store.NodeStateActive) }
		}},
		{"PublishPolicy", "policy_revisions", func(p *policyNet) func() error {
			p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
			params := store.PublishPolicyParams{
				NetworkID: p.net, DocumentID: mustID(p.t), Document: policyText(nodeRule(p.b, p.a), ""),
				UserID: actor, Actor: "user:test", NowUnix: now,
			}
			return func() error {
				_, err := p.s.PublishPolicy(ctx, params)
				return err
			}
		}},
		{"ApproveSubnetRoute", "subnet_routes", func(p *policyNet) func() error {
			id := subnet(p, false)
			params := store.SubnetRouteActionParams{NetworkID: p.net, RouteID: id, ActorID: actor, NowUnix: now,
				Audit: routeAudit(store.AuditActionRouteApprove, &id, now)}
			return func() error {
				_, err := p.s.ApproveSubnetRoute(ctx, params)
				return err
			}
		}},
		{"ApproveExit", "exit_routes", func(p *policyNet) func() error {
			id := exit(p, false)
			params := store.SubnetRouteActionParams{NetworkID: p.net, RouteID: id, ActorID: actor, NowUnix: now,
				Audit: exitAudit(store.AuditActionExitApprove, &id, now)}
			return func() error {
				_, err := p.s.ApproveExit(ctx, params)
				return err
			}
		}},
		// Only withdrawal of an approved offer writes an event (ADR-214, ADR-216).
		{"SetAdvertisedRoutes/withdraw", "subnet_routes", func(p *policyNet) func() error {
			subnet(p, true)
			return func() error {
				_, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, nil, now)
				return err
			}
		}},
		{"SetExitOffer/withdraw", "exit_routes", func(p *policyNet) func() error {
			exit(p, true)
			return func() error { return p.s.SetExitOffer(ctx, p.net, p.a, false, false, now) }
		}},
		{"CreateAPIToken", "api_tokens", func(p *policyNet) func() error {
			user := addUser(p.t, p.s, testUser, inNet(store.RoleNetworkAdmin, &p.net))
			nonce := enableTOTP(p.t, p.s, user, 1, 100)
			params := tokenParams(p.t, user, 1, &p.net, "node:read")
			params.Factor = store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: 101}
			return func() error {
				_, err := p.s.CreateAPIToken(ctx, params)
				return err
			}
		}},
		{"RevokeAPIToken", "api_tokens", func(p *policyNet) func() error {
			user := addUser(p.t, p.s, testUser, memberOf(p.net))
			id := makeToken(p.t, p.s, user, 1, &p.net, "node:read")
			params := store.RevokeAPITokenParams{TokenID: id, NowUnix: now,
				Audit: testAudit(store.AuditActionTokenRevoke, "api_token", &id, now)}
			return func() error { return p.s.RevokeAPIToken(ctx, params) }
		}},
	}
	// Revoking an approved route also changes the policy revision and outbox.
	for _, state := range []store.SubnetRouteState{store.SubnetRouteAdvertised, store.SubnetRouteApproved} {
		approved := state == store.SubnetRouteApproved
		cases = append(cases,
			rollbackCase{"RevokeSubnetRoute/" + string(state), "subnet_routes", func(p *policyNet) func() error {
				id := subnet(p, approved)
				params := store.SubnetRouteActionParams{NetworkID: p.net, RouteID: id, ActorID: actor, NowUnix: now,
					Audit: routeAudit(store.AuditActionRouteRevoke, &id, now)}
				return func() error {
					_, err := p.s.RevokeSubnetRoute(ctx, params)
					return err
				}
			}},
			rollbackCase{"RevokeExit/" + string(state), "exit_routes", func(p *policyNet) func() error {
				id := exit(p, approved)
				params := store.SubnetRouteActionParams{NetworkID: p.net, RouteID: id, ActorID: actor, NowUnix: now,
					Audit: exitAudit(store.AuditActionExitRevoke, &id, now)}
				return func() error {
					_, err := p.s.RevokeExit(ctx, params)
					return err
				}
			}})
	}

	t.Run("Coverage", func(t *testing.T) { checkRollbackCoverage(t, cases) })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPolicyNet(t)
			apply := tc.prepare(p)
			before := allRows(t, p.s)
			for _, step := range []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultCommit} {
				p.s.SetFaultHookForTesting(step)
				if err := apply(); !errors.Is(err, store.ErrStorage) {
					t.Fatalf("%s: got %v, want the injected storage failure", step, err)
				}
				p.reopen()
				if !reflect.DeepEqual(allRows(t, p.s), before) {
					t.Fatalf("%s: rows changed after rollback and reopen", step)
				}
			}
			if err := apply(); err != nil {
				t.Fatalf("without a failure: %v", err)
			}
			after := allRows(t, p.s)
			if len(after["audit_events"]) <= len(before["audit_events"]) {
				t.Error("successful retry added no audit event")
			}
			if reflect.DeepEqual(after[tc.table], before[tc.table]) {
				t.Errorf("successful retry left %s unchanged", tc.table)
			}
		})
	}
}

func checkRollbackCoverage(t *testing.T, cases []rollbackCase) {
	t.Helper()
	repo := reflect.TypeFor[store.Repository]()
	// Refer to the tests themselves so removing one breaks the list (PG-57).
	covered := map[string]func(*testing.T){}
	cover := func(test func(*testing.T), methods ...string) {
		for _, method := range methods {
			if _, ok := repo.MethodByName(method); !ok {
				t.Errorf("%s is not a store.Repository method", method)
			}
			covered[method] = test
		}
	}
	cover(TestSQLite_AuditFaultMatrixAfterReopen,
		"BootstrapInstallation", "CreateNetwork", "UpdateNetwork", "DeleteNetwork",
		"CreatePreAuthCredential", "RevokePreAuthCredential", "EnrollNode", "RenameNode",
		"SetNodeEndpoint", "SetNodeDiscoKey", "ExpireNodes", "CreateTag", "RenameTag", "DeleteTag",
		"SetNodeTags", "SetNodeOwner", "CreateEchoGrant", "DeleteEchoGrant", "PruneAuditEvents",
		"AddRelay", "UpdateRelay", "EnableRelay", "DisableRelay", "RemoveRelay",
		"InsertPendingRelaySigningKey", "GenerateRelaySigningKey", "RotateRelaySigningKey",
		"RetireRelaySigningKey", "RetireAndReplaceRelaySigningKey", "RevokeRelayTokensForNode")
	cover(TestSQLite_AccountAuditFaults,
		"CreateUser", "UpdateUser", "SetPassword", "ClearLoginThrottle", "StartTOTP", "ConfirmTOTP",
		"RotateRecoveryCodes", "ResetTOTP", "GrantRole", "RevokeRole", "CreateSession", "RevokeSession", "RevokeUserSessions")
	cover(TestSQLite_DeleteUserAuditFaultsAfterReopen, "SetUserState")
	cover(TestSQLite_JoinRequests_FaultMatrixAfterReopen,
		"CreateJoinRequest", "ConfirmJoinRequest", "ApproveJoinRequest", "RejectJoinRequest", "MaintainJoinRequests")
	cover(TestSQLite_DNSConfigAuditAtomicRollback, "UpdateDNSSettings", "PutNetworkDNS")
	cover(TestAB13_RotateNodeKey_FaultsLeaveNothing, "RotateNodeKey")
	for _, tc := range cases {
		method, _, _ := strings.Cut(tc.name, "/")
		cover(TestSQLite_RollbackMatrixAfterReopen, method)
	}

	// Only the reads and silent writes in TestAuditCatalog_AllMutationsCovered lack an audit insert.
	for i := range repo.NumMethod() {
		name := repo.Method(i).Name
		switch name {
		case "Authorized", "Ping", "Close", "SchemaVersion", "CheckPolicy", "LatestOutboxCommitPos",
			"AuthenticateSession", "AuthenticateAPIToken", "CountNetworkNodes", "FilterNodes",
			"GetInstallation", "GetNetwork", "GetNetworkByName", "ListNetworks", "GetDNSSettings", "GetNetworkDNS",
			"GetPreAuthCredential", "ListPreAuthCredentials", "FindJoinRequestByCode", "GetJoinRequest", "ListJoinRequests",
			"GetNode", "GetNodeByMachinePubKey", "ListNodes", "GetTag", "ListTags", "ListEchoGrants", "ReadPolicy",
			"ListPolicyVersions", "ListSubnetRoutes", "GetSubnetRoute", "ListExits", "GetExit", "GetRelay", "GetRelayByName",
			"GetActiveRelay", "ListRelays", "ListEnabledRelays", "ListRelaySigningKeys", "ReadRelayState", "ListRelayRevocations",
			"LookupRelayTokenEligibility", "ReadNetworkSnapshotForNode", "ReadNetworkSnapshotForNodeAt", "ListOutboxAfter",
			"ListOutboxEventsAfter", "ListAuditEvents", "QueryAuditEvents", "GetPrincipal", "GetPrincipalByUsername",
			"ListUsers", "GetLoginRecord", "GetLoginRecordByID", "GetRoleBinding", "ListRoleBindings", "GetAPIToken", "ListAPITokens":
			continue
		case "NextHistoryEpoch", "RecordLoginFailure", "TouchSession", "SetNodeNetmapContents", "PruneOutbox",
			"PruneExpiredRetryBindings", "PruneRemovedNodes", "PruneExpiredRelayRevocations", "PruneSessions",
			"PruneReplays", "PruneAPITokens", "TouchAPIToken":
			continue
		}
		if covered[name] == nil {
			t.Errorf("%s: add a rollback case or name the test that checks both faults after reopen", name)
		}
	}
}
