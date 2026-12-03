-- +goose Up
-- Single-row installation bootstrap state (ADR-071, P1-03).
-- singleton_key = 1 enforces at most one row; installation_id enforces canonical lowercase RFC 9562 UUID text (ADR-062).
CREATE TABLE installation (
    singleton_key INTEGER PRIMARY KEY CHECK (singleton_key = 1),
    installation_id TEXT NOT NULL CHECK (
        length(installation_id) = 36 AND
        installation_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
    ),
    bootstrapped_at INTEGER NOT NULL
) STRICT;
