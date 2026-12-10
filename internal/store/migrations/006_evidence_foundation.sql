-- Somas3c Sentinel schema v6: evidence, findings, and assessment records.
-- Findings gain a separate validation outcome. Evidence gains explicit operator
-- approval and immutable content identity. Tool invocations gain execution
-- outcomes and sanitized arguments. Observations gain a tool-invocation link,
-- and hypotheses gain observation links. No network execution is added.

ALTER TABLE findings
    ADD COLUMN validation_state TEXT NOT NULL DEFAULT 'suspected'
        CHECK (validation_state IN (
            'suspected','validated','rejected','inconclusive'
        ));

UPDATE findings
SET validation_state = CASE
    WHEN status = 'validated' THEN 'validated'
    WHEN status = 'false_positive' THEN 'rejected'
    ELSE 'suspected'
END;

CREATE INDEX idx_findings_asset
    ON findings(asset_id, status, severity);

ALTER TABLE evidence_objects
    ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (approval_status IN ('pending','approved'));
ALTER TABLE evidence_objects
    ADD COLUMN approved_by TEXT;
ALTER TABLE evidence_objects
    ADD COLUMN approved_at TEXT;
ALTER TABLE evidence_objects
    ADD COLUMN approval_reason TEXT NOT NULL DEFAULT '';

ALTER TABLE tool_invocations
    ADD COLUMN adapter TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_invocations
    ADD COLUMN execution_status TEXT NOT NULL DEFAULT 'started'
        CHECK (execution_status IN (
            'started','succeeded','failed','cancelled','denied'
        ));
ALTER TABLE tool_invocations
    ADD COLUMN exit_code INTEGER
        CHECK (exit_code IS NULL OR (exit_code >= 0 AND exit_code <= 255));
ALTER TABLE tool_invocations
    ADD COLUMN arguments_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE tool_invocations
    ADD COLUMN error_summary TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_tool_invocations_task_status
    ON tool_invocations(task_id, execution_status, started_at);

ALTER TABLE observations
    ADD COLUMN tool_invocation_id TEXT REFERENCES tool_invocations(id);

CREATE INDEX idx_observations_tool_invocation
    ON observations(tool_invocation_id);

CREATE TABLE hypothesis_observations (
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id),
    observation_id TEXT NOT NULL REFERENCES observations(id),
    relationship TEXT NOT NULL DEFAULT 'supports'
        CHECK (relationship IN ('supports','contradicts')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (hypothesis_id, observation_id)
);

CREATE INDEX idx_hypothesis_observations_observation
    ON hypothesis_observations(observation_id);

CREATE INDEX idx_retests_finding
    ON retests(finding_id, tested_at);

CREATE TRIGGER evidence_hash_insert
BEFORE INSERT ON evidence_objects
WHEN length(NEW.sha256) != 64
  OR NEW.sha256 GLOB '*[^0-9a-f]*'
BEGIN
    SELECT RAISE(ABORT, 'evidence SHA-256 must be 64 lowercase hexadecimal characters');
END;

CREATE TRIGGER evidence_content_no_update
BEFORE UPDATE OF task_id, storage_key, sha256, size_bytes,
                 media_type, evidence_type, collected_at, metadata_json
ON evidence_objects
BEGIN
    SELECT RAISE(ABORT, 'evidence content metadata is immutable');
END;

CREATE TRIGGER evidence_no_delete
BEFORE DELETE ON evidence_objects
BEGIN
    SELECT RAISE(ABORT, 'evidence objects are append-only');
END;

CREATE TRIGGER evidence_approval_no_regress
BEFORE UPDATE OF approval_status ON evidence_objects
WHEN OLD.approval_status = 'approved'
 AND NEW.approval_status <> 'approved'
BEGIN
    SELECT RAISE(ABORT, 'approved evidence cannot be unapproved');
END;

CREATE TRIGGER finding_evidence_no_update
BEFORE UPDATE ON finding_evidence
BEGIN
    SELECT RAISE(ABORT, 'finding evidence links are append-only');
END;

CREATE TRIGGER finding_evidence_no_delete
BEFORE DELETE ON finding_evidence
BEGIN
    SELECT RAISE(ABORT, 'finding evidence links are append-only');
END;

CREATE TRIGGER tool_invocation_identity_no_update
BEFORE UPDATE OF task_id, worker_run_id, tool_name, tool_version,
                 adapter, action_class, target, policy_decision,
                 approval_id, started_at, arguments_json
ON tool_invocations
BEGIN
    SELECT RAISE(ABORT, 'tool invocation identity and arguments are immutable');
END;

CREATE TRIGGER retests_no_update
BEFORE UPDATE ON retests
BEGIN
    SELECT RAISE(ABORT, 'retests are append-only');
END;

CREATE TRIGGER retests_no_delete
BEFORE DELETE ON retests
BEGIN
    SELECT RAISE(ABORT, 'retests are append-only');
END;
