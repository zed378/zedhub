-- +goose Up
-- Allow deleting an empty network while preserving historical audit_events (ADR-078, P1-03, P1-04).
CREATE TABLE audit_events_new (
    event_id BLOB PRIMARY KEY CHECK (length(event_id)=16),
    network_id BLOB NULL CHECK (network_id IS NULL OR length(network_id)=16),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id BLOB NULL,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json)),
    occurred_at INTEGER NOT NULL
) STRICT;

INSERT INTO audit_events_new (
    event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at
)
SELECT event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at
FROM audit_events;

DROP TABLE audit_events;
ALTER TABLE audit_events_new RENAME TO audit_events;

CREATE INDEX audit_events_network_time ON audit_events(network_id,occurred_at,event_id);
CREATE INDEX audit_events_time ON audit_events(occurred_at,event_id);
