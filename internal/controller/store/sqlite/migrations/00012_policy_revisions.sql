-- +goose Up
-- P3-05: accepted ACL policies (ADR-197, ADR-201). A row is never changed.
CREATE TABLE policy_revisions (
    document_id BLOB NOT NULL PRIMARY KEY CHECK (length(document_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16) REFERENCES networks(network_id),
    -- policy_revision of the network at publication.
    revision INTEGER NOT NULL CHECK (revision > 0),
    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
    document TEXT NOT NULL CHECK (length(CAST(document AS BLOB)) <= 65536 AND json_valid(document)),
    -- Who published it. No reference: the history outlives the account.
    created_by BLOB NOT NULL CHECK (length(created_by) = 16),
    created_at INTEGER NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('publish', 'echoImport')),
    UNIQUE (network_id, revision)
) STRICT;
-- The policy in force. NULL means that the echo grants still decide.
ALTER TABLE networks ADD COLUMN policy_document_id BLOB REFERENCES policy_revisions(document_id);
