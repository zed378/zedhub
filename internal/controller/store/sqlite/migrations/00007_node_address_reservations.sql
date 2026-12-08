-- +goose Up
-- ADR-142: reservations outlive node detail; ADR-031/050 forbid address reuse.
CREATE TABLE node_address_reservations (
    node_id BLOB PRIMARY KEY CHECK (length(node_id)=16),
    network_id BLOB NOT NULL CHECK (length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    ipv4 BLOB NOT NULL CHECK (length(ipv4)=4),
    ipv6 BLOB NOT NULL CHECK (length(ipv6)=16),
    UNIQUE (network_id,ipv4),
    UNIQUE (network_id,ipv6)
) STRICT;
INSERT INTO node_address_reservations (node_id, network_id, ipv4, ipv6)
    SELECT node_id, network_id, ipv4, ipv6 FROM address_allocations;
-- +goose StatementBegin
CREATE TRIGGER reserve_node_addresses AFTER INSERT ON address_allocations
BEGIN
    INSERT INTO node_address_reservations (node_id, network_id, ipv4, ipv6)
        VALUES (NEW.node_id, NEW.network_id, NEW.ipv4, NEW.ipv6);
END;
-- +goose StatementEnd
CREATE INDEX nodes_removed_age ON nodes(removed_at,node_id) WHERE state = 'removed';
