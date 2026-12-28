-- +goose Up
-- P3-09: internal DNS (ADR-209). No row in network_dns means that DNS is off.
CREATE TABLE dns_settings (
    singleton_key INTEGER NOT NULL PRIMARY KEY CHECK (singleton_key = 1),
    base_domain TEXT NOT NULL CHECK (length(base_domain) BETWEEN 4 AND 120),
    updated_at INTEGER NOT NULL
) STRICT;
INSERT INTO dns_settings (singleton_key, base_domain, updated_at) VALUES (1, 'zedhub.internal', 0);

CREATE TABLE network_dns (
    network_id BLOB NOT NULL PRIMARY KEY CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    split_routes TEXT NOT NULL
        CHECK (length(split_routes) <= 16384 AND json_valid(split_routes) AND json_type(split_routes) = 'array'),
    updated_at INTEGER NOT NULL
) STRICT;
