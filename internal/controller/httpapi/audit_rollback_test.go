package httpapi_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/joincode"
)

func (f *fixture) reopen() {
	f.t.Helper()
	if err := f.db.Close(); err != nil {
		f.t.Fatal(err)
	}
	db, err := sqlite.Open(context.Background(), sqlite.Config{Path: f.path})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = db.Close() })
	f.db = db
	f.start()
}

// exec changes the database behind the store, as admin_p105_test.go does.
func (f *fixture) exec(statement string) {
	f.t.Helper()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(context.Background(), statement); err != nil {
		f.t.Fatal(err)
	}
}

func allDBRows(t *testing.T, f *fixture) map[string][]string {
	t.Helper()
	ctx := context.Background()
	raw, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	tableRows, err := raw.QueryContext(ctx, `SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tableRows.Next() {
		var name string
		if err := tableRows.Scan(&name); err != nil {
			_ = tableRows.Close()
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := tableRows.Err(); err != nil {
		_ = tableRows.Close()
		t.Fatal(err)
	}
	_ = tableRows.Close()

	out := map[string][]string{}
	for _, name := range names {
		rows, err := raw.QueryContext(ctx, `SELECT * FROM "`+name+`" ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		for rows.Next() {
			vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			line, err := json.Marshal(vals)
			if err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			out[name] = append(out[name], string(line))
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		_ = rows.Close()
	}
	return out
}

// TestAB15_AuditFailureRollsBackAfterReopen verifies that every relay, join
// request, and DNS write route stores nothing when the audit insert
// fails, checked after closing and reopening the database (PG-57 (c), hard rule 8).
func TestAB15_AuditFailureRollsBackAfterReopen(t *testing.T) {
	type call struct {
		caller     *browser
		method     string
		path       string
		body       string
		wantStatus int
	}
	cases := []struct {
		name    string
		prepare func(*testing.T, *fixture, *browser) call
	}{
		{
			name: "CreateRelay",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				f.network(owner, "net-a", "100.64.0.0/16")
				return call{owner.copy("Idempotency-Key", "relay-create-1"), "POST", v1 + "/relays", relayBody("relay-1"), 201}
			},
		},
		{
			name: "UpdateRelay",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				f.network(owner, "net-a", "100.64.0.0/16")
				created := owner.want(201, "POST", v1+"/relays", relayBody("relay-1"))
				path := v1 + "/relays/" + created.str("relayId")
				return call{owner.copy("If-Match", created.header.Get("ETag")), "PATCH", path, `{"tcpPort":8443}`, 200}
			},
		},
		{
			name: "DisableRelay",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				f.network(owner, "net-a", "100.64.0.0/16")
				created := owner.want(201, "POST", v1+"/relays", relayBody("relay-1"))
				path := v1 + "/relays/" + created.str("relayId")
				return call{owner.copy("If-Match", created.header.Get("ETag")), "PATCH", path, `{"enabled":false}`, 200}
			},
		},
		{
			name: "EnableRelay",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				f.network(owner, "net-a", "100.64.0.0/16")
				created := owner.want(201, "POST", v1+"/relays", relayBody("relay-1"))
				path := v1 + "/relays/" + created.str("relayId")
				disabled := owner.copy("If-Match", created.header.Get("ETag")).want(200, "PATCH", path, `{"enabled":false}`)
				return call{owner.copy("If-Match", disabled.header.Get("ETag")), "PATCH", path, `{"enabled":true}`, 200}
			},
		},
		{
			name: "DeleteRelay",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				f.network(owner, "net-a", "100.64.0.0/16")
				created := owner.want(201, "POST", v1+"/relays", relayBody("relay-1"))
				path := v1 + "/relays/" + created.str("relayId")
				return call{owner.copy("If-Match", created.header.Get("ETag")), "DELETE", path, "", 204}
			},
		},
		{
			name: "ConfirmEnrollImmediate",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				netA := f.network(owner, "net-a", "100.64.0.0/16")
				f.addUser("alice", f.grant(store.RoleMember, netA))
				alice := f.login("alice")
				_, code, fp := f.makeJoinRequest(netA, 1, "laptop")
				body := fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp)
				return call{alice, "POST", v1 + "/enrollments/confirm", body, 200}
			},
		},
		{
			name: "ConfirmEnrollPending",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				netA := owner.want(201, "POST", v1+"/networks", `{"name":"gated","ipv4Prefix":"100.64.0.0/16","requireApproval":true}`).str("networkId")
				f.addUser("alice", f.grant(store.RoleMember, netA))
				alice := f.login("alice")
				_, code, fp := f.makeJoinRequest(netA, 2, "pending-laptop")
				body := fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp)
				return call{alice, "POST", v1 + "/enrollments/confirm", body, 200}
			},
		},
		{
			name: "ConfirmReauth",
			prepare: func(t *testing.T, f *fixture, owner *browser) call {
				netA := f.network(owner, "net-a", "100.64.0.0/16")
				netID, err := store.ParseID(netA)
				if err != nil {
					t.Fatal(err)
				}
				f.addUser("alice", f.grant(store.RoleMember, netA))
				alice := f.login("alice")
				reqID, code, fp := f.makeJoinRequest(netA, 3, "reauth-node")
				alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp))
				if _, err := f.db.TransitionNodeState(context.Background(), store.TransitionNodeStateParams{
					NetworkID: netID, NodeID: reqID, ToState: store.NodeStateExpired, NowUnix: f.now.Unix(),
					Audit: store.AuditInput{
						Actor: "test", Action: store.AuditActionNodeExpire, TargetType: "node",
						TargetID: &reqID, Outcome: "success", OccurredAt: f.now.Unix(),
					},
				}); err != nil {
					t.Fatal(err)
				}
				reID, err := store.NewID()
				if err != nil {
					t.Fatal(err)
				}
				reCode, err := joincode.New()
				if err != nil {
					t.Fatal(err)
				}
				mac := joincode.MAC(testJoinPepper, reCode)
				mKey := [32]byte{3, 0x11}
				nKey := [32]byte{3, 0x33}
				if _, err := f.db.CreateJoinRequest(context.Background(), store.CreateJoinRequestParams{
					RequestID: reID, NetworkID: netID, MachinePubKey: mKey, NodePubKey: nKey,
					ClientOpID: []byte{3, 9, 9, 9, 9}, SuggestedName: "reauth-node", CodeHMAC: &mac, NowUnix: f.now.Unix(),
					Audit: store.AuditInput{
						Actor: "test", Action: store.AuditActionJoinCreate, TargetType: "join_request",
						TargetID: &reID, Outcome: "success", OccurredAt: f.now.Unix(),
					},
				}); err != nil {
					t.Fatal(err)
				}
				body := fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, reCode, fp)
				return call{alice, "POST", v1 + "/enrollments/confirm", body, 200}
			},
		},
		{
			name: "ApproveJoinRequest",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				netA := owner.want(201, "POST", v1+"/networks", `{"name":"gated","ipv4Prefix":"100.64.0.0/16","requireApproval":true}`).str("networkId")
				f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
				f.addUser("alice", f.grant(store.RoleMember, netA))
				admin, _, _ := f.enroll("admin-a")
				alice := f.login("alice")
				srvTag := owner.want(201, "POST", v1+"/networks/"+netA+"/tags", `{"name":"srv"}`).str("tagId")
				reqID, code, fp := f.makeJoinRequest(netA, 4, "approve-me")
				alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp))
				path := v1 + "/networks/" + netA + "/nodes/" + reqID.String() + "/approve"
				return call{admin.copy("Idempotency-Key", "app-fault-1"), "POST", path, fmt.Sprintf(`{"tagIds":[%q]}`, srvTag), 200}
			},
		},
		{
			name: "RejectJoinRequest",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				netA := owner.want(201, "POST", v1+"/networks", `{"name":"gated","ipv4Prefix":"100.64.0.0/16","requireApproval":true}`).str("networkId")
				f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
				f.addUser("alice", f.grant(store.RoleMember, netA))
				admin, _, _ := f.enroll("admin-a")
				alice := f.login("alice")
				reqID, code, fp := f.makeJoinRequest(netA, 5, "reject-me")
				alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp))
				path := v1 + "/networks/" + netA + "/nodes/" + reqID.String() + "/reject"
				return call{admin.copy("Idempotency-Key", "rej-fault-1"), "POST", path, "", 200}
			},
		},
		{
			name: "PutNetworkDNS_Enable",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				netA := f.network(owner, "net-a", "100.64.0.0/16")
				path := v1 + "/networks/" + netA + "/dns"
				tag := owner.want(200, "GET", path, "").header.Get("ETag")
				body := `{"enabled":true,"splitRoutes":[{"domain":"corp.example","servers":["192.0.2.1"]}]}`
				return call{owner.copy("If-Match", tag), "PUT", path, body, 200}
			},
		},
		{
			name: "PutNetworkDNS_Disable",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				netA := f.network(owner, "net-a", "100.64.0.0/16")
				path := v1 + "/networks/" + netA + "/dns"
				tag := owner.want(200, "GET", path, "").header.Get("ETag")
				enabled := owner.copy("If-Match", tag).want(200, "PUT", path, `{"enabled":true,"splitRoutes":[]}`)
				return call{owner.copy("If-Match", enabled.header.Get("ETag")), "PUT", path, `{"enabled":false,"splitRoutes":[]}`, 200}
			},
		},
		{
			name: "PutDNSSettings",
			prepare: func(_ *testing.T, f *fixture, owner *browser) call {
				netA := f.network(owner, "net-a", "100.64.0.0/16")
				dnsPath := v1 + "/networks/" + netA + "/dns"
				dnsTag := owner.want(200, "GET", dnsPath, "").header.Get("ETag")
				owner.copy("If-Match", dnsTag).want(200, "PUT", dnsPath, `{"enabled":true,"splitRoutes":[]}`)
				tag := owner.want(200, "GET", v1+"/dns/settings", "").header.Get("ETag")
				return call{owner.copy("If-Match", tag), "PUT", v1 + "/dns/settings", `{"baseDomain":"office.internal"}`, 200}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.addUser("boss", ownerGrant)
			owner, _, _ := f.enroll("boss")
			req := tc.prepare(t, f, owner)
			before := allDBRows(t, f)
			// A trigger would look like bad input (400). A missing table is a fault of the server.
			f.exec(`ALTER TABLE audit_events RENAME TO audit_events_away`)
			r := req.caller.want(500, req.method, req.path, req.body)
			if r.str("type") != "urn:zedhub:problem:internal" {
				t.Errorf("problem type = %q", r.str("type"))
			}
			f.exec(`ALTER TABLE audit_events_away RENAME TO audit_events`)
			f.reopen()
			if !reflect.DeepEqual(allDBRows(t, f), before) {
				t.Fatal("rows changed after rollback and reopen")
			}
			req.caller.want(req.wantStatus, req.method, req.path, req.body)
			if reflect.DeepEqual(allDBRows(t, f)["audit_events"], before["audit_events"]) {
				t.Error("no audit event written without injection")
			}
		})
	}
}
