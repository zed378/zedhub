-- +goose Up
-- P3-08: join requests for login and approval (ADR-205, ADR-206).
CREATE TABLE join_requests (
    request_id BLOB NOT NULL PRIMARY KEY CHECK (length(request_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    purpose TEXT NOT NULL CHECK (purpose IN ('enroll', 'reauth')),
    node_id BLOB NULL CHECK (node_id IS NULL OR length(node_id) = 16),
    machine_pubkey BLOB NOT NULL CHECK (length(machine_pubkey) = 32),
    node_pubkey BLOB NOT NULL CHECK (length(node_pubkey) = 32),
    disco_pubkey BLOB NULL CHECK (disco_pubkey IS NULL OR length(disco_pubkey) = 32),
    client_op_id BLOB NOT NULL CHECK (length(client_op_id) BETWEEN 1 AND 128),
    suggested_name TEXT NOT NULL CHECK (length(suggested_name) <= 64),
    state TEXT NOT NULL CHECK (state IN ('awaiting_user', 'awaiting_approval', 'closed')),
    outcome TEXT NULL CHECK (outcome IS NULL OR outcome IN ('approved', 'rejected', 'expired', 'voided')),
    code_hmac BLOB NULL CHECK (code_hmac IS NULL OR length(code_hmac) = 32),
    credential_id BLOB NULL CHECK (credential_id IS NULL OR length(credential_id) = 16),
    confirmed_by_user_id BLOB NULL CHECK (confirmed_by_user_id IS NULL OR length(confirmed_by_user_id) = 16)
        REFERENCES users(user_id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    closed_at INTEGER NULL,
    FOREIGN KEY (network_id, node_id) REFERENCES nodes(network_id, node_id) ON DELETE RESTRICT,
    FOREIGN KEY (network_id, credential_id) REFERENCES preauth_credentials(network_id, credential_id) ON DELETE RESTRICT,
    CHECK ((purpose = 'reauth') = (node_id IS NOT NULL)),
    CHECK ((state = 'closed') = (outcome IS NOT NULL)),
    CHECK ((state = 'closed') = (closed_at IS NOT NULL)),
    CHECK ((state = 'awaiting_user') = (code_hmac IS NOT NULL)),
    CHECK (confirmed_by_user_id IS NULL OR credential_id IS NULL),
    CHECK (state <> 'awaiting_user' OR credential_id IS NULL),
    CHECK (state <> 'awaiting_user' OR confirmed_by_user_id IS NULL),
    CHECK (state <> 'awaiting_approval' OR confirmed_by_user_id IS NOT NULL OR credential_id IS NOT NULL),
    CHECK (expires_at > created_at)
) STRICT;

-- At most one open request per machine key and per node key, and one live login code.
CREATE UNIQUE INDEX join_requests_open_machine ON join_requests(machine_pubkey) WHERE state <> 'closed';
CREATE UNIQUE INDEX join_requests_open_node_pubkey ON join_requests(node_pubkey) WHERE state <> 'closed';
CREATE UNIQUE INDEX join_requests_code_hmac ON join_requests(code_hmac) WHERE state = 'awaiting_user' AND code_hmac IS NOT NULL;
CREATE INDEX join_requests_network_state ON join_requests(network_id, state, created_at, request_id);
CREATE INDEX join_requests_state_expires ON join_requests(state, expires_at, request_id);
CREATE INDEX join_requests_client_op ON join_requests(client_op_id, machine_pubkey);
CREATE INDEX join_requests_confirmed_by ON join_requests(confirmed_by_user_id) WHERE state <> 'closed' AND confirmed_by_user_id IS NOT NULL;
CREATE INDEX join_requests_closed_at ON join_requests(closed_at, request_id) WHERE state = 'closed';

-- Cross-table guard: an open enroll request and a node row never share a machine key (ADR-206).
-- +goose StatementBegin
CREATE TRIGGER join_requests_no_existing_machine BEFORE INSERT ON join_requests
WHEN NEW.purpose = 'enroll' AND NEW.state <> 'closed'
    AND EXISTS (SELECT 1 FROM nodes WHERE machine_pubkey = NEW.machine_pubkey)
BEGIN SELECT RAISE(ABORT, 'machine key already exists'); END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER nodes_no_open_enroll_machine BEFORE INSERT ON nodes
WHEN EXISTS (SELECT 1 FROM join_requests WHERE purpose = 'enroll' AND state <> 'closed' AND machine_pubkey = NEW.machine_pubkey)
BEGIN SELECT RAISE(ABORT, 'open enroll request exists for machine key'); END;
-- +goose StatementEnd
