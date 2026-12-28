-- +goose Up
-- P3-08: owners and tags of nodes (ADR-205).
ALTER TABLE nodes ADD COLUMN owner_user_id BLOB REFERENCES users(user_id) ON DELETE RESTRICT;
CREATE INDEX nodes_owner ON nodes(owner_user_id, network_id) WHERE owner_user_id IS NOT NULL;

CREATE TABLE tags (
    tag_id BLOB NOT NULL PRIMARY KEY CHECK (length(tag_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16) REFERENCES networks(network_id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 32),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (network_id, name),
    UNIQUE (network_id, tag_id)
) STRICT;

CREATE TABLE node_tags (
    network_id BLOB NOT NULL,
    node_id BLOB NOT NULL,
    tag_id BLOB NOT NULL,
    PRIMARY KEY (network_id, node_id, tag_id),
    FOREIGN KEY (network_id, node_id) REFERENCES nodes(network_id, node_id) ON DELETE RESTRICT,
    FOREIGN KEY (network_id, tag_id) REFERENCES tags(network_id, tag_id) ON DELETE RESTRICT
) STRICT;
CREATE INDEX node_tags_tag ON node_tags(network_id, tag_id, node_id);

CREATE TABLE preauth_credential_tags (
    network_id BLOB NOT NULL,
    credential_id BLOB NOT NULL,
    tag_id BLOB NOT NULL,
    PRIMARY KEY (network_id, credential_id, tag_id),
    FOREIGN KEY (network_id, credential_id) REFERENCES preauth_credentials(network_id, credential_id) ON DELETE RESTRICT,
    FOREIGN KEY (network_id, tag_id) REFERENCES tags(network_id, tag_id) ON DELETE RESTRICT
) STRICT;
CREATE INDEX preauth_credential_tags_tag ON preauth_credential_tags(network_id, tag_id);

-- A node has an owner or tags, never both. The triggers also stop a defect in the code.
-- +goose StatementBegin
CREATE TRIGGER node_tags_no_owner BEFORE INSERT ON node_tags
WHEN EXISTS (SELECT 1 FROM nodes WHERE node_id = NEW.node_id AND owner_user_id IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'node has an owner'); END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER nodes_owner_no_tags BEFORE UPDATE OF owner_user_id ON nodes
WHEN NEW.owner_user_id IS NOT NULL AND EXISTS (SELECT 1 FROM node_tags WHERE node_id = NEW.node_id)
BEGIN SELECT RAISE(ABORT, 'node has tags'); END;
-- +goose StatementEnd
