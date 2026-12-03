-- +goose Up
-- Node names are unique within a network; duplicate legacy data fails closed (ADR-096).
CREATE UNIQUE INDEX nodes_network_name ON nodes(network_id, name);
