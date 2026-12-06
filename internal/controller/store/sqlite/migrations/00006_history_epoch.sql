-- +goose Up
-- ADR-114: a clock-independent singleton survives controller process restarts.
CREATE TABLE history_epoch (
    singleton_key INTEGER PRIMARY KEY CHECK (singleton_key = 1),
    value INTEGER NOT NULL CHECK (typeof(value) = 'integer' AND value >= 0)
);
INSERT INTO history_epoch (singleton_key, value) VALUES (1, 0);
