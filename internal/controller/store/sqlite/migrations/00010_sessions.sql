-- +goose Up
-- P3-02: browser sessions (ADR-137, ADR-196). Only the SHA-256 of a token is stored.
CREATE TABLE sessions (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    user_id BLOB NOT NULL CHECK (length(user_id) = 16) REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    auth_level TEXT NOT NULL CHECK (auth_level IN ('password', 'totp')),
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    idle_expires_at INTEGER NOT NULL,
    abs_expires_at INTEGER NOT NULL,
    revoked_at INTEGER NULL,
    revoked_reason TEXT NULL CHECK (revoked_reason IS NULL OR revoked_reason IN (
        'logout', 'relogin', 'evicted', 'password_changed', 'totp_changed', 'role_changed',
        'user_disabled', 'user_deleted', 'admin_revoke', 'restore'
    )),
    CHECK (idle_expires_at >= created_at AND idle_expires_at <= abs_expires_at),
    CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
) STRICT;
CREATE INDEX sessions_user_live ON sessions(user_id, created_at, session_id) WHERE revoked_at IS NULL;
CREATE INDEX sessions_idle_expiry ON sessions(idle_expires_at);
