-- +goose Up
-- P3-01: local accounts, second factors, role bindings and login failures (ADR-137, ADR-195).
CREATE TABLE users (
    user_id BLOB PRIMARY KEY CHECK (length(user_id) = 16),
    username TEXT NOT NULL UNIQUE CHECK (length(username) >= 3 AND length(username) <= 64),
    display_name TEXT NOT NULL CHECK (length(display_name) <= 128),
    password_hash TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'disabled', 'deleted')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    disabled_at INTEGER NULL,
    deleted_at INTEGER NULL,
    -- A deleted account keeps its row, so its name is never given to another person.
    CHECK ((state = 'deleted') = (password_hash = '')),
    CHECK (length(password_hash) <= 512),
    CHECK ((state = 'deleted') = (deleted_at IS NOT NULL)),
    CHECK (state <> 'disabled' OR disabled_at IS NOT NULL)
) STRICT;
CREATE INDEX users_created ON users(created_at, user_id) WHERE state <> 'deleted';

-- The secret is encrypted with a key that is kept outside the database.
CREATE TABLE totp_credentials (
    user_id BLOB PRIMARY KEY CHECK (length(user_id) = 16) REFERENCES users(user_id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('pending', 'enabled')),
    key_version INTEGER NOT NULL CHECK (key_version >= 1),
    nonce BLOB NOT NULL CHECK (length(nonce) = 24),
    secret_ciphertext BLOB NOT NULL CHECK (length(secret_ciphertext) >= 17 AND length(secret_ciphertext) <= 128),
    last_used_step INTEGER NULL,
    created_at INTEGER NOT NULL,
    confirmed_at INTEGER NULL,
    CHECK ((state = 'enabled') = (confirmed_at IS NOT NULL))
) STRICT;

CREATE TABLE totp_recovery_codes (
    code_id BLOB PRIMARY KEY CHECK (length(code_id) = 16),
    user_id BLOB NOT NULL CHECK (length(user_id) = 16) REFERENCES users(user_id) ON DELETE CASCADE,
    salt BLOB NOT NULL CHECK (length(salt) = 32),
    verifier BLOB NOT NULL CHECK (length(verifier) = 32),
    created_at INTEGER NOT NULL,
    used_at INTEGER NULL
) STRICT;
CREATE INDEX totp_recovery_codes_unused ON totp_recovery_codes(user_id, code_id) WHERE used_at IS NULL;

CREATE TABLE role_bindings (
    binding_id BLOB PRIMARY KEY CHECK (length(binding_id) = 16),
    user_id BLOB NOT NULL CHECK (length(user_id) = 16) REFERENCES users(user_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'network-admin', 'network-auditor', 'member')),
    network_id BLOB NULL CHECK (network_id IS NULL OR length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL CHECK (length(created_by) >= 1),
    CHECK ((role = 'owner') = (network_id IS NULL))
) STRICT;
-- NULL values are distinct in a UNIQUE index, so the global role needs its own.
CREATE UNIQUE INDEX role_bindings_global ON role_bindings(user_id, role) WHERE network_id IS NULL;
CREATE UNIQUE INDEX role_bindings_network ON role_bindings(network_id, user_id, role) WHERE network_id IS NOT NULL;
CREATE INDEX role_bindings_user ON role_bindings(user_id);
CREATE INDEX role_bindings_created ON role_bindings(created_at, binding_id);

CREATE TABLE login_throttle (
    user_id BLOB PRIMARY KEY CHECK (length(user_id) = 16) REFERENCES users(user_id) ON DELETE CASCADE,
    failed_attempts INTEGER NOT NULL CHECK (failed_attempts >= 1),
    next_allowed_at INTEGER NOT NULL,
    locked_until INTEGER NOT NULL
) STRICT;
