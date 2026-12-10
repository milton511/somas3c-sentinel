-- Somas3c Sentinel schema v2: execution-control foundations.
-- Execution is disabled by default. No worker process is launched by this schema.

CREATE TABLE execution_control (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    execution_enabled INTEGER NOT NULL DEFAULT 0
        CHECK (execution_enabled IN (0, 1)),
    kill_switch_active INTEGER NOT NULL DEFAULT 0
        CHECK (kill_switch_active IN (0, 1)),
    kill_switch_reason TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

INSERT INTO execution_control (
    singleton_id,
    execution_enabled,
    kill_switch_active,
    kill_switch_reason,
    updated_by,
    updated_at
) VALUES (
    1,
    0,
    0,
    '',
    'schema-migration',
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
);

ALTER TABLE worker_runs
    ADD COLUMN worker_id TEXT NOT NULL DEFAULT '';

ALTER TABLE worker_runs
    ADD COLUMN lease_token_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE worker_runs
    ADD COLUMN lease_expires_at TEXT;

ALTER TABLE worker_runs
    ADD COLUMN heartbeat_at TEXT;

ALTER TABLE worker_runs
    ADD COLUMN cancel_requested_at TEXT;

ALTER TABLE worker_runs
    ADD COLUMN cancel_acknowledged_at TEXT;

ALTER TABLE worker_runs
    ADD COLUMN cancellation_reason TEXT NOT NULL DEFAULT '';

ALTER TABLE worker_runs
    ADD COLUMN request_budget INTEGER NOT NULL DEFAULT 0
        CHECK (request_budget >= 0);

ALTER TABLE worker_runs
    ADD COLUMN requests_used INTEGER NOT NULL DEFAULT 0
        CHECK (requests_used >= 0 AND requests_used <= request_budget);

-- Only one claimed, running or cancellation-pending run may exist per task.
CREATE UNIQUE INDEX idx_worker_runs_one_active_per_task
    ON worker_runs(task_id)
    WHERE status IN ('claimed', 'running', 'cancel_requested');

CREATE INDEX idx_worker_runs_lease_expiry
    ON worker_runs(status, lease_expires_at)
    WHERE lease_expires_at IS NOT NULL;

CREATE INDEX idx_worker_runs_worker_id
    ON worker_runs(worker_id, status)
    WHERE worker_id <> '';
