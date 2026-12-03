-- +goose Up
-- P1 physical SQLite schema (ADR-061, ADR-062, P1-01 section 16.2.1).
CREATE TABLE networks (
    network_id BLOB PRIMARY KEY CHECK (length(network_id)=16),
    name TEXT NOT NULL UNIQUE,
    ipv4_prefix TEXT NOT NULL,
    ipv6_ula_prefix TEXT NOT NULL UNIQUE,
    require_approval INTEGER NOT NULL CHECK (require_approval IN (0,1)),
    node_key_lifetime_s INTEGER NOT NULL CHECK (node_key_lifetime_s > 0),
    policy_revision INTEGER NOT NULL DEFAULT 0 CHECK (policy_revision >= 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE nodes (
    node_id BLOB PRIMARY KEY CHECK (length(node_id)=16),
    network_id BLOB NOT NULL CHECK (length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    machine_pubkey BLOB NOT NULL CHECK (length(machine_pubkey)=32) UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('active','disabled','expired','removed')),
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    removed_at INTEGER NULL,
    UNIQUE (network_id,node_id)
) STRICT;
CREATE INDEX nodes_network_state ON nodes(network_id,state,node_id);
CREATE INDEX nodes_network_created ON nodes(network_id,created_at,node_id);

CREATE TABLE node_public_keys (
    key_id BLOB PRIMARY KEY CHECK (length(key_id)=16),
    network_id BLOB NOT NULL,
    node_id BLOB NOT NULL,
    node_pubkey BLOB NOT NULL CHECK (length(node_pubkey)=32) UNIQUE,
    disco_pubkey BLOB NULL CHECK (disco_pubkey IS NULL OR length(disco_pubkey)=32),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    superseded_at INTEGER NULL,
    FOREIGN KEY (network_id,node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    UNIQUE (network_id,node_id,key_id)
) STRICT;
CREATE UNIQUE INDEX node_public_keys_current
    ON node_public_keys(node_id) WHERE superseded_at IS NULL;
CREATE INDEX node_public_keys_history ON node_public_keys(network_id,node_id,created_at);

CREATE TABLE address_allocations (
    allocation_id BLOB PRIMARY KEY CHECK (length(allocation_id)=16),
    network_id BLOB NOT NULL,
    node_id BLOB NOT NULL,
    ipv4 BLOB NOT NULL CHECK (length(ipv4)=4),
    ipv6 BLOB NOT NULL CHECK (length(ipv6)=16),
    allocated_at INTEGER NOT NULL,
    FOREIGN KEY (network_id,node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    UNIQUE (network_id,ipv4),
    UNIQUE (network_id,ipv6),
    UNIQUE (network_id,node_id)
) STRICT;

CREATE TABLE preauth_credentials (
    credential_id BLOB PRIMARY KEY CHECK (length(credential_id)=16),
    network_id BLOB NOT NULL CHECK (length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    verifier_version INTEGER NOT NULL CHECK (verifier_version = 1),
    salt BLOB NOT NULL CHECK (length(salt)=32),
    lookup_tag BLOB NOT NULL CHECK (length(lookup_tag)=32),
    verifier BLOB NOT NULL CHECK (length(verifier)=32),
    reusable INTEGER NOT NULL CHECK (reusable IN (0,1)),
    use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER NULL,
    revoked_at INTEGER NULL,
    created_by TEXT NOT NULL,
    UNIQUE (network_id,credential_id)
) STRICT;
CREATE UNIQUE INDEX preauth_credentials_lookup
    ON preauth_credentials(network_id,lookup_tag);
CREATE INDEX preauth_credentials_expiry
    ON preauth_credentials(network_id,expires_at,revoked_at);

CREATE TABLE enrollment_retry_bindings (
    client_op_id BLOB NOT NULL CHECK (length(client_op_id) BETWEEN 1 AND 128),
    machine_pubkey BLOB NOT NULL CHECK (length(machine_pubkey)=32),
    credential_id BLOB NOT NULL CHECK (length(credential_id)=16)
        REFERENCES preauth_credentials(credential_id) ON DELETE RESTRICT,
    network_id BLOB NOT NULL CHECK (length(network_id)=16),
    node_pubkey BLOB NOT NULL CHECK (length(node_pubkey)=32),
    node_id BLOB NOT NULL CHECK (length(node_id)=16),
    committed_at INTEGER NOT NULL,
    PRIMARY KEY (client_op_id,machine_pubkey),
    FOREIGN KEY (network_id,node_id) REFERENCES nodes(network_id,node_id),
    FOREIGN KEY (network_id,credential_id)
        REFERENCES preauth_credentials(network_id,credential_id)
) STRICT;
CREATE INDEX enrollment_retry_bindings_expiry
    ON enrollment_retry_bindings(network_id,committed_at);

CREATE TABLE audit_events (
    event_id BLOB PRIMARY KEY CHECK (length(event_id)=16),
    network_id BLOB NULL CHECK (network_id IS NULL OR length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id BLOB NULL,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json)),
    occurred_at INTEGER NOT NULL
) STRICT;
CREATE INDEX audit_events_network_time ON audit_events(network_id,occurred_at,event_id);
CREATE INDEX audit_events_time ON audit_events(occurred_at,event_id);

CREATE TABLE netmap_outbox (
    commit_pos INTEGER PRIMARY KEY AUTOINCREMENT CHECK (commit_pos > 0),
    network_id BLOB NOT NULL CHECK (length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    policy_revision INTEGER NOT NULL CHECK (policy_revision >= 0),
    scope_node_id BLOB NULL CHECK (scope_node_id IS NULL OR length(scope_node_id)=16),
    change_kind TEXT NOT NULL,
    committed_at INTEGER NOT NULL
) STRICT;
CREATE INDEX netmap_outbox_network_position ON netmap_outbox(network_id,commit_pos);

CREATE TABLE echo_grants (
    grant_id BLOB PRIMARY KEY CHECK (length(grant_id)=16),
    network_id BLOB NOT NULL CHECK (length(network_id)=16),
    source_node_id BLOB NOT NULL CHECK (length(source_node_id)=16),
    dest_node_id BLOB NOT NULL CHECK (length(dest_node_id)=16),
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    CONSTRAINT echo_grants_source_node_fk
        FOREIGN KEY (network_id,source_node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT echo_grants_dest_node_fk
        FOREIGN KEY (network_id,dest_node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT echo_grants_unique_directed_pair
        UNIQUE (network_id,source_node_id,dest_node_id),
    CONSTRAINT echo_grants_no_self_grant
        CHECK (source_node_id <> dest_node_id)
) STRICT;
