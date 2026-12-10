-- Somas3c Sentinel schema v4: operator-granted, auditable request budgets.
-- Budgets default to zero; production execution remains disabled by default.

CREATE TABLE engagement_request_budgets (
    engagement_id TEXT PRIMARY KEY REFERENCES engagements(id),
    cap INTEGER NOT NULL DEFAULT 0 CHECK (cap >= 0),
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE budget_grants (
    grant_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id),
    worker_run_id TEXT NOT NULL UNIQUE REFERENCES worker_runs(id),
    granted_budget INTEGER NOT NULL CHECK (granted_budget > 0),
    actor TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    revoked_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked'))
);

CREATE INDEX idx_budget_grants_worker_run
    ON budget_grants(worker_run_id);

CREATE INDEX idx_budget_grants_engagement
    ON budget_grants(engagement_id);
