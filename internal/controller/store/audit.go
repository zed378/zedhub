package store

import "encoding/json"

// Audit actions without an owner in another file. The text of an action is
// stored for a year, so it never changes (ADR-210).
const (
	AuditActionPreAuthCreate     = "preauth_key.create"
	AuditActionPreAuthRevoke     = "preauth_key.revoke"
	AuditActionNodeEnroll        = "node.enroll"
	AuditActionNodeRename        = "node.rename"
	AuditActionNodeEndpointSet   = "node.endpoint.set"
	AuditActionNodeEndpointClear = "node.endpoint.clear"
	AuditActionNodeDiscoKeySet   = "node.disco_key.set"
	AuditActionNodeDisable       = "node.disable"
	AuditActionNodeEnable        = "node.enable"
	AuditActionNodeRemove        = "node.remove"
	AuditActionNodeTagsSet       = "node.tags.set"
	AuditActionNodeOwnerSet      = "node.owner.set"
	AuditActionTagCreate         = "tag.create"
	AuditActionTagRename         = "tag.rename"
	AuditActionTagDelete         = "tag.delete"
	AuditActionGrantCreate       = "grant.create"
	AuditActionGrantRevoke       = "grant.revoke"
	AuditActionPolicyPublish     = "policy.publish"
	AuditActionPolicyImport      = "policy.importEcho"
	AuditActionAuditPrune        = "audit.prune"
	AuditActionSystemRestore     = "system.restore"
	AuditActionNetworkRestore    = "network.restore"

	// AuditKeyTokenID names the API token of a change in the metadata.
	AuditKeyTokenID = "apiTokenId"
	// AuditKeyPreAuthKeyID names the pre-auth key that admitted a node, never its secret.
	AuditKeyPreAuthKeyID = "preAuthKeyId"
	// AuditActorRetention removes audit events that reached their end.
	AuditActorRetention = "system:retention"
	// AuditActorRestore records changes made by a database restore (ADR-232).
	AuditActorRestore = "system:restore"
	// AuditRetentionSeconds is the one year of Q-10 (initial value).
	AuditRetentionSeconds = int64(365 * 24 * 60 * 60)
)

// Limits of the metadata that a reader gets (initial values).
const (
	maxAuditText = 256
	maxAuditList = 256
)

// auditActions lists every action with the metadata keys that a reader may see.
// AuditInput.Validate refuses any other action, so a new one cannot be written
// before it is here. A key that is missing here is stored but never shown.
var auditActions = map[string][]string{
	AuditActionSystemBootstrap: nil,
	AuditActionNetworkCreate:   {"ipv4Prefix", "ipv6UlaPrefix", "requireApproval", "nodeKeyLifetimeS"},
	AuditActionNetworkUpdate: {
		"ipv4Prefix", "nodeKeyLifetimeS", "changed", "requireApprovalBefore", "requireApprovalAfter",
	},
	AuditActionNetworkDelete:     nil,
	AuditActionDNSSettingsUpdate: {"baseDomainBefore", "baseDomainAfter"},
	AuditActionNetworkDNSUpdate:  {"enabledBefore", "enabledAfter", "routeCountBefore", "routeCountAfter"},

	AuditActionPreAuthCreate: {"reusable", "expiresAt", "tagIds"},
	AuditActionPreAuthRevoke: nil,
	AuditActionJoinCreate:    {AuditKeyPreAuthKeyID},
	AuditActionJoinConfirm:   nil,
	AuditActionJoinApprove:   {"tagIds"},
	AuditActionJoinReject:    nil,
	AuditActionJoinExpire:    nil,
	AuditActionJoinVoid:      {"reason"},

	AuditActionNodeEnroll:        {AuditKeyPreAuthKeyID},
	AuditActionNodeReauth:        {AuditKeyPreAuthKeyID},
	AuditActionNodeKeyRotate:     nil,
	AuditActionNodeRename:        {"name"},
	AuditActionNodeEndpointSet:   {"endpointSet"},
	AuditActionNodeEndpointClear: {"endpointSet"},
	AuditActionNodeDiscoKeySet:   nil,
	AuditActionNodeDisable:       {"toState", "reason"},
	AuditActionNodeEnable:        {"toState"},
	AuditActionNodeRemove:        {"toState"},
	AuditActionNodeExpire:        {"toState"},
	AuditActionNodeTagsSet:       {"tagIds", "previousOwnerCleared"},
	AuditActionNodeOwnerSet:      {"ownerUserId"},
	AuditActionTagCreate:         nil,
	AuditActionTagRename:         nil,
	AuditActionTagDelete:         nil,

	AuditActionGrantCreate:   {"sourceNodeId", "destNodeId"},
	AuditActionGrantRevoke:   {"sourceNodeId", "destNodeId"},
	AuditActionPolicyPublish: {"previousRevision", "revision", "schemaVersion", "ruleCount", "testCount"},
	AuditActionPolicyImport:  {"previousRevision", "revision", "schemaVersion", "ruleCount", "testCount"},
	AuditActionRouteApprove:  {"nodeId", "prefix"},
	AuditActionRouteRevoke:   {"nodeId", "prefix"},
	AuditActionRouteWithdraw: {"nodeId", "prefix"},
	AuditActionExitApprove:   {"nodeId", "prefix"},
	AuditActionExitRevoke:    {"nodeId", "prefix"},
	AuditActionExitWithdraw:  {"nodeId", "prefix"},

	AuditActionRelayAdd:         {"name", "hostname", "tlsServerName", "tcpPort", "udpStunPort"},
	AuditActionRelayUpdate:      {"name", "hostname", "tlsServerName", "tcpPort", "udpStunPort", "changed"},
	AuditActionRelayEnable:      {"name"},
	AuditActionRelayDisable:     {"name"},
	AuditActionRelayRemove:      {"name"},
	AuditActionRelayKeyGenerate: {"keyId"},
	AuditActionRelayKeyRotate:   {"keyId", "previousKeyId", "activateAt", "verifyUntil"},
	AuditActionRelayKeyRetire:   {"keyId", "reason", "forceNoSigning", "replacementKeyId"},
	AuditActionRelayTokenRevoke: {"nodeId", "reason"},

	AuditActionUserCreate:          {"userId"},
	AuditActionUserUpdate:          {"changed"},
	AuditActionUserDisable:         {"userId", "toState"},
	AuditActionUserEnable:          {"userId", "toState"},
	AuditActionUserDelete:          {"userId", "toState"},
	AuditActionUserPasswordChange:  nil,
	AuditActionUserPasswordReset:   {"userId"},
	AuditActionUserUnlock:          {"userId"},
	AuditActionRoleGrant:           {"userId", "role", "networkId"},
	AuditActionRoleRevoke:          {"userId", "role", "networkId", "reason"},
	AuditActionTOTPEnrollStart:     nil,
	AuditActionTOTPEnroll:          nil,
	AuditActionTOTPReset:           {"userId"},
	AuditActionRecoveryCodesRotate: nil,
	AuditActionSessionCreate:       {"method"},
	AuditActionSessionLogout:       nil,
	AuditActionSessionRevoke:       {"userId", "revokedCount"},

	AuditActionTokenCreate: {"name", "scopes", "networkId", "expiresAt"},
	AuditActionTokenRevoke: {"userId", "reason"},

	AuditActionAuditPrune: {"deletedCount", "cutoffAt"},
	AuditActionSystemRestore: {
		"historyEpochBefore", "historyEpochAfter",
		"relayMapRevisionBefore", "relayMapRevisionAfter",
		"relayFeedRevisionBefore", "relayFeedRevisionAfter",
		"networks", "disabledNodes", "revokedPreAuthKeys", "voidedJoinRequests",
		"revokedSessions", "revokedAPITokens", "deletedReplays", "deletedLoginThrottles", "deletedOutboxRows",
	},
	AuditActionNetworkRestore: {
		"policyRevisionBefore", "policyRevisionAfter",
		"disabledNodes", "revokedPreAuthKeys", "voidedJoinRequests", "deletedOutboxRows",
	},
}

// IsAuditAction reports whether the controller can write this action.
func IsAuditAction(action string) bool {
	_, ok := auditActions[action]
	return ok
}

// AuditMetadata returns the part of the stored metadata that a reader may see.
// Text that does not have the expected form gives no metadata, never an error,
// so one old event cannot block a listing (AB-21).
func AuditMetadata(action, raw string) map[string]any {
	out := map[string]any{}
	var in map[string]any
	if json.Unmarshal([]byte(raw), &in) != nil {
		return out
	}
	for _, key := range auditActions[action] {
		if v, ok := in[key]; ok && plainAuditValue(v) {
			out[key] = v
		}
	}
	// Any change can come from an API token (ADR-213).
	if id, ok := in[AuditKeyTokenID].(string); ok && IsAuditAction(action) && len(id) <= maxAuditText {
		out[AuditKeyTokenID] = id
	}
	// Any node change can carry what the policy now names in vain (ADR-197).
	if w, ok := in["policyWarnings"].(map[string]any); ok && IsAuditAction(action) {
		note := map[string]any{}
		for _, key := range []string{"count", "pointers", "unavailable"} {
			if v, ok := w[key]; ok && plainAuditValue(v) {
				note[key] = v
			}
		}
		if len(note) > 0 {
			out["policyWarnings"] = note
		}
	}
	return out
}

func plainAuditValue(v any) bool {
	switch v := v.(type) {
	case bool, float64:
		return true
	case string:
		return len(v) <= maxAuditText
	case []any:
		if len(v) > maxAuditList {
			return false
		}
		for _, e := range v {
			if s, ok := e.(string); !ok || len(s) > maxAuditText {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// AuditQuery selects audit events. Empty fields select everything.
type AuditQuery struct {
	// NetworkID also finds the events of a deleted network (ADR-087). Global
	// selects events outside any network and excludes NetworkID.
	NetworkID *ID
	Global    bool

	Actor, Action, TargetType string
	TargetID                  *ID
	// From is inclusive and To exclusive, in Unix seconds.
	From, To *int64
	// OldestFirst turns the order around. The newest event comes first otherwise.
	OldestFirst bool
	Page        PageRequest
}
