-- +goose Up
-- P3-04: Idempotency-Key records of the management API (ADR-199). They hold no
-- response and no key, only digests and the ID of the object that was made.
CREATE TABLE management_replays (
    user_id BLOB NOT NULL CHECK (length(user_id) = 16) REFERENCES users(user_id) ON DELETE CASCADE,
    route_digest BLOB NOT NULL CHECK (length(route_digest) = 32),
    key_digest BLOB NOT NULL CHECK (length(key_digest) = 32),
    body_digest BLOB NOT NULL CHECK (length(body_digest) = 32),
    target_id BLOB NOT NULL CHECK (length(target_id) = 16),
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, route_digest, key_digest)
) STRICT;
CREATE INDEX management_replays_expiry ON management_replays(expires_at);
