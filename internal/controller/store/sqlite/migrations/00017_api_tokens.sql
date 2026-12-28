-- +goose Up
-- P4-01: API tokens (ADR-213). Only a hash of a token is stored.
CREATE TABLE api_tokens (
    token_id BLOB PRIMARY KEY CHECK (length(token_id) = 16),
    user_id BLOB NOT NULL CHECK (length(user_id) = 16) REFERENCES users(user_id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    scopes TEXT NOT NULL CHECK (length(scopes) <= 1024 AND json_valid(scopes) AND json_type(scopes) = 'array'),
    -- No foreign key: the deletion of a network revokes the token with an audit event.
    network_id BLOB NULL CHECK (network_id IS NULL OR length(network_id) = 16),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER NULL,
    revoked_at INTEGER NULL,
    revoked_reason TEXT NULL CHECK (revoked_reason IS NULL OR revoked_reason IN (
        'request', 'network_deleted', 'password_changed', 'totp_changed',
        'user_disabled', 'user_deleted', 'admin_revoke', 'restore'
    )),
    CHECK (expires_at > created_at),
    CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
) STRICT;
CREATE INDEX api_tokens_user ON api_tokens(user_id, created_at, token_id);
CREATE INDEX api_tokens_expiry ON api_tokens(expires_at);

-- The roles that a token can use: those that its user had when it was made. A
-- later role never widens a token, and a lost role leaves it at once.
CREATE TABLE api_token_bindings (
    token_id BLOB NOT NULL REFERENCES api_tokens(token_id) ON DELETE CASCADE,
    binding_id BLOB NOT NULL REFERENCES role_bindings(binding_id) ON DELETE CASCADE,
    PRIMARY KEY (token_id, binding_id)
) STRICT;
CREATE INDEX api_token_bindings_binding ON api_token_bindings(binding_id);
