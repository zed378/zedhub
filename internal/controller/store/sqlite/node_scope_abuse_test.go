package sqlite_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// P1-01/AB-15: removing a node query's network predicate must not let a
// foreign network rename, redirect or disable the node, or publish a change.
func TestAB15_CrossNetworkNodeMutationsPreserveAllState(t *testing.T) {
	for _, operation := range []string{"rename", "endpoint", "disable"} {
		t.Run(operation, func(t *testing.T) {
			s, netID, now := openNodeNameTestStore(t)
			token := createNodeNameTestCredential(t, s, netID, now)
			enrolled, err := s.EnrollNode(t.Context(), makeNodeNameEnrollmentParams(t, netID, token, "victim", 1, now+1))
			if err != nil {
				t.Fatal(err)
			}
			foreignID := mustID(t)
			if _, err := s.CreateNetwork(t.Context(), store.CreateNetworkParams{
				NetworkID: foreignID, Name: "foreign", IPv4Prefix: "100.64.21.0/24",
				IPv6ULAPrefix: "fd12:3456:0021::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
				Audit: testAudit("network.create", "network", &foreignID, now),
			}); err != nil {
				t.Fatal(err)
			}
			nodeID := enrolled.Node.Node.NodeID
			audit := testAudit(map[string]string{
				"rename": store.AuditActionNodeRename, "endpoint": store.AuditActionNodeEndpointSet, "disable": store.AuditActionNodeDisable,
			}[operation], "node", &nodeID, now+2)
			before := enrollmentState(t, s)
			var result *store.NodeRecord
			switch operation {
			case "rename":
				result, err = s.RenameNode(t.Context(), store.RenameNodeParams{
					NetworkID: foreignID, NodeID: nodeID, Name: "hijacked", NowUnix: now + 2, Audit: audit,
				})
			case "endpoint":
				result, err = s.SetNodeEndpoint(t.Context(), store.SetNodeEndpointParams{
					NetworkID: foreignID, NodeID: nodeID, Endpoint: "192.0.2.1:51820", NowUnix: now + 2, Audit: audit,
				})
			case "disable":
				result, err = s.TransitionNodeState(t.Context(), store.TransitionNodeStateParams{
					NetworkID: foreignID, NodeID: nodeID, ToState: store.NodeStateDisabled, NowUnix: now + 2, Audit: audit,
				})
			}
			if !errors.Is(err, store.ErrNotFound) || result != nil {
				t.Fatalf("foreign mutation: err=%v result-present=%t, want not-found and no result", err, result != nil)
			}
			if !reflect.DeepEqual(before, enrollmentState(t, s)) {
				t.Fatal("foreign mutation changed persistent state, audit or outbox")
			}
		})
	}
}
