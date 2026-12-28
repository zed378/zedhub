package store_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB21_AuditMetadataProjection(t *testing.T) {
	const secret = "synthetic-secret-value"
	long := strings.Repeat("x", 257)
	for name, tc := range map[string]struct{ action, raw, want string }{
		"known keys":         {store.AuditActionNodeDisable, `{"toState":"disabled","reason":"ownerDeleted"}`, `{"reason":"ownerDeleted","toState":"disabled"}`},
		"unknown key":        {store.AuditActionNodeDisable, `{"toState":"disabled","token":"` + secret + `"}`, `{"toState":"disabled"}`},
		"key of another":     {store.AuditActionNodeEnroll, `{"toState":"` + secret + `"}`, `{}`},
		"unknown action":     {"old.action", `{"toState":"` + secret + `"}`, `{}`},
		"nested object":      {store.AuditActionNodeDisable, `{"toState":{"a":"` + secret + `"}}`, `{}`},
		"list of objects":    {store.AuditActionNodeTagsSet, `{"tagIds":[{"a":"` + secret + `"}]}`, `{}`},
		"list of text":       {store.AuditActionNodeTagsSet, `{"tagIds":["a","b"],"previousOwnerCleared":true}`, `{"previousOwnerCleared":true,"tagIds":["a","b"]}`},
		"long text":          {store.AuditActionNodeDisable, `{"toState":"` + long + `"}`, `{}`},
		"not JSON":           {store.AuditActionNodeDisable, secret, `{}`},
		"not an object":      {store.AuditActionNodeDisable, `["` + secret + `"]`, `{}`},
		"null":               {store.AuditActionNodeDisable, `null`, `{}`},
		"policy warnings":    {store.AuditActionNodeRemove, `{"toState":"removed","policyWarnings":{"count":1,"pointers":["/allow/0"],"x":"` + secret + `"}}`, `{"policyWarnings":{"count":1,"pointers":["/allow/0"]},"toState":"removed"}`},
		"warnings, unknown":  {"old.action", `{"policyWarnings":{"count":1}}`, `{}`},
		"warnings, unlisted": {store.AuditActionNodeRemove, `{"policyWarnings":{"x":"` + secret + `"}}`, `{}`},
		"no policy to check": {store.AuditActionNodeRemove, `{"policyWarnings":{"unavailable":true}}`, `{"policyWarnings":{"unavailable":true}}`},
	} {
		got, err := json.Marshal(store.AuditMetadata(tc.action, tc.raw))
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: %s (%v), want %s", name, got, err, tc.want)
		}
	}
}

func TestAuditCatalog_UnknownActionRefused(t *testing.T) {
	in := store.AuditInput{Actor: "test", Action: "node.vanish", TargetType: "node", Outcome: "success"}
	if err := in.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("unknown action: %v", err)
	}
	in.Action = store.AuditActionNodeRemove
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestAuditCatalog_AllMutationsCovered makes everyone who adds a repository
// method decide whether it needs an audit event (hard rule 8). A method that
// takes audit input needs no entry.
func TestAuditCatalog_AllMutationsCovered(t *testing.T) {
	reads := []string{
		"Authorized", "Ping", "Close", "SchemaVersion", "CheckPolicy", "LatestOutboxCommitPos", "AuthenticateSession", "AuthenticateAPIToken",
		"CountNetworkNodes", "FilterNodes",
	}
	// These write without an audit event, each for the reason beside it.
	silent := []string{
		"NextHistoryEpoch",             // Counter of controller starts (ADR-114).
		"RecordLoginFailure",           // Outsiders could fill the table (ADR-196).
		"TouchSession",                 // Idle time only (ADR-196).
		"SetNodeNetmapContents",        // Follows the protocol of the agent (ADR-203).
		"PruneOutbox",                  // Retention of rows without own meaning.
		"PruneExpiredRetryBindings",    // The same.
		"PruneRemovedNodes",            // The removal has its event (ADR-142).
		"PruneExpiredRelayRevocations", // The same.
		"PruneSessions",                // The same.
		"PruneReplays",                 // The same.
		"PruneAPITokens",               // The same.
		"TouchAPIToken",                // Time of the last use only (ADR-213).
	}
	// These build the event themselves, from facts that only the transaction knows.
	internal := []string{"PublishPolicy", "ExpireNodes", "MaintainJoinRequests", "SetAdvertisedRoutes", "SetExitOffer"}

	repo := reflect.TypeFor[store.Repository]()
	auditInput := reflect.TypeFor[store.AuditInput]()
	seen := map[string]bool{}
	for i := range repo.NumMethod() {
		m := repo.Method(i)
		seen[m.Name] = true
		audited := false
		for j := range m.Type.NumIn() {
			audited = audited || holds(m.Type.In(j), auditInput, 3)
		}
		listed := slices.Contains(reads, m.Name) || slices.Contains(silent, m.Name) || slices.Contains(internal, m.Name)
		read := false
		for _, prefix := range []string{"Get", "List", "Read", "Lookup", "Query", "Find", "Load"} {
			read = read || strings.HasPrefix(m.Name, prefix)
		}
		if n := btoi(audited) + btoi(listed) + btoi(read); n != 1 {
			t.Errorf("%s: takes audit input %t, listed here %t, named as a read %t; want exactly one", m.Name, audited, listed, read)
		}
	}
	for _, name := range slices.Concat(reads, silent, internal) {
		if !seen[name] {
			t.Errorf("%s is listed here but not in the repository", name)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func holds(in, want reflect.Type, depth int) bool {
	if in == want {
		return true
	}
	if in.Kind() == reflect.Pointer {
		in = in.Elem()
	}
	if in.Kind() != reflect.Struct || depth == 0 {
		return false
	}
	for i := range in.NumField() {
		if holds(in.Field(i).Type, want, depth-1) {
			return true
		}
	}
	return false
}
