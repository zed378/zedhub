-- +goose Up
-- P4-04: approved subnet routes (ADR-214).
CREATE TABLE subnet_routes (
    route_id BLOB NOT NULL PRIMARY KEY CHECK (length(route_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    node_id BLOB NOT NULL CHECK (length(node_id) = 16),
    prefix TEXT NOT NULL CHECK (length(prefix) BETWEEN 4 AND 43),
    family INTEGER NOT NULL CHECK (family IN (4, 6)),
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
CREATE INDEX subnet_routes_network_state ON subnet_routes(network_id, state, node_id, route_id);
CREATE INDEX subnet_routes_node ON subnet_routes(network_id, node_id, prefix);
-- The last snapshot of the node carried the routes of its peers (protocol 1.5).
ALTER TABLE nodes ADD COLUMN netmap_routes INTEGER NOT NULL DEFAULT 0 CHECK (netmap_routes IN (0, 1));
