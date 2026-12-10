-- Somas3c Sentinel schema v7: evidence and finding invariant hardening.
-- Correct legacy rows that could bypass verification, distinguish abandoned
-- tool invocations from running ones, and enforce approval, evidence, and
-- append-only invariants at the database boundary.

DROP TRIGGER IF EXISTS evidence_approval_no_regress;

UPDATE evidence_objects
SET approval_status = 'pending',
    approved_by = NULL,
    approved_at = NULL,
    approval_reason = ''
WHERE approval_status = 'approved'
  AND (
      approved_by IS NULL OR trim(approved_by) = ''
      OR approved_at IS NULL OR trim(approved_at) = ''
      OR approval_reason IS NULL OR trim(approval_reason) = ''
  );

CREATE TRIGGER evidence_approval_no_regress
BEFORE UPDATE OF approval_status ON evidence_objects
WHEN OLD.approval_status = 'approved'
 AND NEW.approval_status <> 'approved'
BEGIN
    SELECT RAISE(ABORT, 'approved evidence cannot be unapproved');
END;

CREATE TRIGGER evidence_approval_metadata_required
BEFORE INSERT ON evidence_objects
WHEN NEW.approval_status = 'approved'
 AND (
     NEW.approved_by IS NULL OR trim(NEW.approved_by) = ''
     OR NEW.approved_at IS NULL OR trim(NEW.approved_at) = ''
     OR NEW.approval_reason IS NULL OR trim(NEW.approval_reason) = ''
 )
BEGIN
    SELECT RAISE(ABORT, 'approved evidence requires approval metadata');
END;

CREATE TRIGGER evidence_approval_transition_requires_metadata
BEFORE UPDATE OF approval_status ON evidence_objects
WHEN NEW.approval_status = 'approved'
 AND (
     NEW.approved_by IS NULL OR trim(NEW.approved_by) = ''
     OR NEW.approved_at IS NULL OR trim(NEW.approved_at) = ''
     OR NEW.approval_reason IS NULL OR trim(NEW.approval_reason) = ''
 )
BEGIN
    SELECT RAISE(ABORT, 'approved evidence requires approval metadata');
END;

CREATE TRIGGER evidence_approval_metadata_no_update
BEFORE UPDATE OF approved_by, approved_at, approval_reason ON evidence_objects
WHEN OLD.approval_status = 'approved'
BEGIN
    SELECT RAISE(ABORT, 'approved evidence metadata is immutable');
END;

UPDATE findings
SET validation_state = 'suspected',
    updated_at = updated_at
WHERE validation_state = 'validated'
  AND NOT EXISTS (
      SELECT 1
      FROM finding_evidence fe
      JOIN evidence_objects eo ON eo.id = fe.evidence_id
      WHERE fe.finding_id = findings.id
        AND eo.approval_status = 'approved'
  );

CREATE TRIGGER finding_validation_requires_evidence_insert
BEFORE INSERT ON findings
WHEN NEW.validation_state = 'validated'
 AND NOT EXISTS (
     SELECT 1
     FROM finding_evidence fe
     JOIN evidence_objects eo ON eo.id = fe.evidence_id
     WHERE fe.finding_id = NEW.id
       AND eo.approval_status = 'approved'
 )
BEGIN
    SELECT RAISE(ABORT, 'validated findings require approved evidence');
END;

CREATE TRIGGER finding_validation_requires_evidence_update
BEFORE UPDATE OF validation_state ON findings
WHEN NEW.validation_state = 'validated'
 AND NOT EXISTS (
     SELECT 1
     FROM finding_evidence fe
     JOIN evidence_objects eo ON eo.id = fe.evidence_id
     WHERE fe.finding_id = NEW.id
       AND eo.approval_status = 'approved'
 )
BEGIN
    SELECT RAISE(ABORT, 'validated findings require approved evidence');
END;

CREATE TABLE tool_invocations_new (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    worker_run_id TEXT REFERENCES worker_runs(id),
    tool_name TEXT NOT NULL,
    tool_version TEXT,
    action_class TEXT NOT NULL,
    target TEXT,
    policy_decision TEXT NOT NULL
        CHECK (policy_decision IN (
            'allow','deny','approval_pending','error'
        )),
    approval_id TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    result_summary TEXT,
    adapter TEXT NOT NULL DEFAULT '',
    execution_status TEXT NOT NULL DEFAULT 'started'
        CHECK (execution_status IN (
            'started','succeeded','failed','cancelled','denied','unknown'
        )),
    exit_code INTEGER
        CHECK (exit_code IS NULL OR (exit_code >= 0 AND exit_code <= 255)),
    arguments_json TEXT NOT NULL DEFAULT '{}',
    error_summary TEXT NOT NULL DEFAULT ''
);

INSERT INTO tool_invocations_new (
    id, task_id, worker_run_id, tool_name, tool_version, action_class,
    target, policy_decision, approval_id, started_at, finished_at,
    result_summary, adapter, execution_status, exit_code, arguments_json,
    error_summary
)
SELECT
    id, task_id, worker_run_id, tool_name, tool_version, action_class,
    target, policy_decision, approval_id, started_at, finished_at,
    result_summary, adapter,
    CASE
        WHEN execution_status = 'started'
         AND finished_at IS NOT NULL
         AND trim(finished_at) <> ''
        THEN 'unknown'
        ELSE execution_status
    END,
    exit_code, arguments_json, error_summary
FROM tool_invocations;

DROP TABLE tool_invocations;

ALTER TABLE tool_invocations_new RENAME TO tool_invocations;

CREATE INDEX idx_tool_invocations_task
    ON tool_invocations(task_id, started_at);

CREATE INDEX idx_tool_invocations_task_status
    ON tool_invocations(task_id, execution_status, started_at);

CREATE TRIGGER tool_invocation_identity_no_update
BEFORE UPDATE OF task_id, worker_run_id, tool_name, tool_version,
                 adapter, action_class, target, policy_decision,
                 approval_id, started_at, arguments_json
ON tool_invocations
BEGIN
    SELECT RAISE(ABORT, 'tool invocation identity and arguments are immutable');
END;

CREATE TRIGGER tool_invocation_terminal_no_update
BEFORE UPDATE OF execution_status, result_summary, error_summary,
                 exit_code, finished_at
ON tool_invocations
WHEN OLD.execution_status IN (
    'succeeded','failed','cancelled','denied','unknown'
)
BEGIN
    SELECT RAISE(ABORT, 'tool invocation outcome is immutable');
END;

CREATE TRIGGER observations_no_update
BEFORE UPDATE ON observations
BEGIN
    SELECT RAISE(ABORT, 'observations are append-only');
END;

CREATE TRIGGER observations_no_delete
BEFORE DELETE ON observations
BEGIN
    SELECT RAISE(ABORT, 'observations are append-only');
END;

CREATE TRIGGER hypothesis_observations_no_update
BEFORE UPDATE ON hypothesis_observations
BEGIN
    SELECT RAISE(ABORT, 'hypothesis observation links are append-only');
END;

CREATE TRIGGER hypothesis_observations_no_delete
BEFORE DELETE ON hypothesis_observations
BEGIN
    SELECT RAISE(ABORT, 'hypothesis observation links are append-only');
END;
