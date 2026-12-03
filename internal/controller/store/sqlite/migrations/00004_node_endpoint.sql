-- +goose Up
-- Add optional host-admin-configured numeric UDP endpoint per node (ADR-091, P1-08).
ALTER TABLE nodes ADD COLUMN endpoint TEXT NULL
    CHECK (endpoint IS NULL OR (length(endpoint) >= 1 AND length(endpoint) <= 64));
