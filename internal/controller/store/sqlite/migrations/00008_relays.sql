-- +goose Up
-- P2-04: installation-global relay map (ADR-026 owner-only relay:manage, ADR-039 ports, ADR-168 TCP/TLS only).
CREATE TABLE relays (
    relay_id BLOB PRIMARY KEY CHECK (length(relay_id) = 16),
    name TEXT NOT NULL UNIQUE CHECK (length(name) >= 1 AND length(name) <= 64),
    hostname TEXT NOT NULL CHECK (length(hostname) >= 1 AND length(hostname) <= 253),
    tls_server_name TEXT NOT NULL CHECK (length(tls_server_name) >= 1 AND length(tls_server_name) <= 253),
    tcp_port INTEGER NOT NULL CHECK (typeof(tcp_port) = 'integer' AND tcp_port >= 1 AND tcp_port <= 65535),
    udp_relay_port INTEGER NOT NULL CHECK (typeof(udp_relay_port) = 'integer' AND udp_relay_port = 0),
    udp_stun_port INTEGER NOT NULL CHECK (typeof(udp_stun_port) = 'integer' AND udp_stun_port >= 0 AND udp_stun_port <= 65535),
    ipv4_addr BLOB NULL CHECK (ipv4_addr IS NULL OR length(ipv4_addr) = 4),
    ipv6_addr BLOB NULL CHECK (ipv6_addr IS NULL OR length(ipv6_addr) = 16),
    identity_pubkey BLOB NOT NULL UNIQUE CHECK (length(identity_pubkey) = 32), -- relay Ed25519 identity (ADR-166)
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    removed_at INTEGER NULL,
    CHECK (removed_at IS NULL OR enabled = 0)
) STRICT;
CREATE INDEX relays_enabled_name ON relays(enabled, name) WHERE removed_at IS NULL;

-- Singleton monotonic relay-map revision, feed revision, and optional installation-wide revocation cutoff (ADR-136, ADR-166).
CREATE TABLE relay_map_state (
    singleton_key INTEGER PRIMARY KEY CHECK (singleton_key = 1),
    revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 0),
    feed_revision INTEGER NOT NULL CHECK (typeof(feed_revision) = 'integer' AND feed_revision >= 0),
    revoked_before_unix_s INTEGER NULL CHECK (revoked_before_unix_s IS NULL OR (typeof(revoked_before_unix_s) = 'integer' AND revoked_before_unix_s >= 0))
) STRICT;
INSERT INTO relay_map_state (singleton_key, revision, feed_revision, revoked_before_unix_s) VALUES (1, 0, 0, NULL);

-- Signing-key metadata; never private bytes. The file is named by key_id.
CREATE TABLE relay_signing_keys (
    key_id BLOB PRIMARY KEY CHECK (length(key_id) = 8),
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
    created_at INTEGER NOT NULL,
    activate_at INTEGER NOT NULL,
    verify_until INTEGER NULL, -- set when a newer key replaces this one
    retired_at INTEGER NULL,
    compromised_at INTEGER NULL, -- ends relay sessions admitted under this key
    CHECK (compromised_at IS NULL OR retired_at IS NOT NULL)
) STRICT;

-- Small revocation list (ADR-136, ADR-166): a cutoff per node.
-- Intentionally omits foreign keys to networks/nodes so blocks survive node detail pruning (ADR-142).
CREATE TABLE relay_revocations (
    revocation_id BLOB PRIMARY KEY CHECK (length(revocation_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16),
    node_id BLOB NOT NULL CHECK (length(node_id) = 16),
    revoked_before_unix_s INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN (
        'node_disabled', 'node_removed', 'node_expired', 'key_rotated', 'manual', 'restore'
    )),
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX relay_revocations_expiry ON relay_revocations(expires_at, revocation_id);
CREATE INDEX relay_revocations_node ON relay_revocations(node_id, revoked_before_unix_s);
