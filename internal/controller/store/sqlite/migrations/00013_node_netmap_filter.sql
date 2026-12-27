-- +goose Up
-- P3-06: whether the last netmap of the node could carry a policy filter, that
-- is protocol 1.2 or later (ADR-203).
ALTER TABLE nodes ADD COLUMN netmap_filter INTEGER NOT NULL DEFAULT 0 CHECK (netmap_filter IN (0, 1));
