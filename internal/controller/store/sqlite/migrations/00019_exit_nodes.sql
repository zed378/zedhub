-- +goose Up
-- P4-05: approved exit nodes (ADR-216). They have their own table, so that a
-- default route can never be read as a subnet route.
CREATE TABLE exit_routes (
    exit_id BLOB NOT NULL PRIMARY KEY CHECK (length(exit_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    node_id BLOB NOT NULL CHECK (length(node_id) = 16),
    prefix TEXT NOT NULL CHECK (prefix IN ('0.0.0.0/0', '::/0')),
    state TEXT NOT NULL CHECK (state IN ('advertised', 'approved', 'withdrawn', 'revoked')),
    advertised_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    approved_at INTEGER NULL,
    approved_by BLOB NULL CHECK (approved_by IS NULL OR length(approved_by) = 16),
    revoked_at INTEGER NULL,
    revoked_by BLOB NULL CHECK (revoked_by IS NULL OR length(revoked_by) = 16),
    FOREIGN KEY (network_id, node_id) REFERENCES nodes(network_id, node_id) ON DELETE RESTRICT,
    UNIQUE (network_id, node_id, prefix),
    CHECK ((state = 'approved') = (approved_at IS NOT NULL AND approved_by IS NOT NULL)),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
) STRICT;
CREATE INDEX exit_routes_network_state ON exit_routes(network_id, state, node_id);
-- The last snapshot of the node carried the exit nodes of its network (protocol 1.6).
ALTER TABLE nodes ADD COLUMN netmap_exits INTEGER NOT NULL DEFAULT 0 CHECK (netmap_exits IN (0, 1));
