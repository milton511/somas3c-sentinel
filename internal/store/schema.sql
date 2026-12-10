CREATE TABLE engagements (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    client TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft','active','paused','closed')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE authorizations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id),
    document_ref TEXT NOT NULL,
    document_sha256 TEXT NOT NULL CHECK (length(document_sha256) = 64),
    signed_by TEXT NOT NULL,
    approved_by TEXT,
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','revoked','expired')),
    created_at TEXT NOT NULL,
    approved_at TEXT,
    CHECK (starts_at < expires_at)
);

CREATE INDEX idx_authorizations_engagement
    ON authorizations(engagement_id, status, expires_at);

CREATE TABLE assets (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL
        CHECK (kind IN ('domain','ip','cidr','url','service','endpoint','repository','cloud_resource')),
    canonical_value TEXT NOT NULL,
    display_value TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(kind, canonical_value)
);

CREATE TABLE asset_relationships (
    id TEXT PRIMARY KEY,
    parent_asset_id TEXT NOT NULL REFERENCES assets(id),
    child_asset_id TEXT NOT NULL REFERENCES assets(id),
    relationship TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 1.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    observed_at TEXT NOT NULL,
    CHECK (parent_asset_id <> child_asset_id),
    UNIQUE(parent_asset_id, child_asset_id, relationship)
);

CREATE TABLE scope_assets (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id),
    asset_id TEXT NOT NULL REFERENCES assets(id),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected','revoked')),
    source TEXT NOT NULL
        CHECK (source IN ('manual','import','discovered')),
    approved_by TEXT,
    approved_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, asset_id)
);

CREATE INDEX idx_scope_assets_engagement
    ON scope_assets(engagement_id, status);

CREATE TABLE scope_asset_ports (
    scope_asset_id TEXT NOT NULL REFERENCES scope_assets(id),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL DEFAULT 'tcp'
        CHECK (protocol IN ('tcp','udp')),
    PRIMARY KEY(scope_asset_id, port, protocol)
);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id),
    authorization_id TEXT NOT NULL REFERENCES authorizations(id),
    title TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN (
        'recon',
        'enumeration',
        'vulnerability_assessment',
        'validation',
        'post_exploitation',
        'cleanup',
        'reporting',
        'retest'
    )),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN (
            'draft','queued','running','paused',
            'completed','failed','cancelled'
        )),
    priority INTEGER NOT NULL DEFAULT 50
        CHECK (priority BETWEEN 0 AND 100),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_tasks_engagement
    ON tasks(engagement_id, created_at);

CREATE INDEX idx_tasks_status
    ON tasks(status, priority DESC);

CREATE TABLE task_scope_assets (
    task_id TEXT NOT NULL REFERENCES tasks(id),
    scope_asset_id TEXT NOT NULL REFERENCES scope_assets(id),
    added_at TEXT NOT NULL,
    PRIMARY KEY(task_id, scope_asset_id)
);

CREATE TABLE hypotheses (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    asset_id TEXT REFERENCES assets(id),
    title TEXT NOT NULL,
    vulnerability_class TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'proposed'
        CHECK (status IN (
            'proposed','approved','testing',
            'confirmed','rejected','blocked'
        )),
    confidence REAL NOT NULL DEFAULT 0.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE observations (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    asset_id TEXT REFERENCES assets(id),
    source TEXT NOT NULL,
    observation_type TEXT NOT NULL,
    value TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 1.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    observed_at TEXT NOT NULL
);

CREATE INDEX idx_observations_task
    ON observations(task_id, observed_at);

CREATE TABLE worker_runs (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    worker_type TEXT NOT NULL,
    worker_version TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    exit_code INTEGER,
    resource_usage_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE tool_invocations (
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
    result_summary TEXT
);

CREATE INDEX idx_tool_invocations_task
    ON tool_invocations(task_id, started_at);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    asset_id TEXT REFERENCES assets(id),
    hypothesis_id TEXT REFERENCES hypotheses(id),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    vulnerability_class TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('info','low','medium','high','critical')),
    status TEXT NOT NULL DEFAULT 'candidate'
        CHECK (status IN (
            'candidate','validated','false_positive',
            'accepted','fixed','retest_required'
        )),
    confidence REAL NOT NULL DEFAULT 0.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    cwe TEXT,
    cvss_vector TEXT,
    remediation TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_findings_task
    ON findings(task_id, status, severity);

CREATE TABLE evidence_objects (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    storage_key TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    media_type TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_evidence_task
    ON evidence_objects(task_id, collected_at);

CREATE TABLE finding_evidence (
    finding_id TEXT NOT NULL REFERENCES findings(id),
    evidence_id TEXT NOT NULL REFERENCES evidence_objects(id),
    relationship TEXT NOT NULL DEFAULT 'supports',
    PRIMARY KEY(finding_id, evidence_id)
);

CREATE TABLE retests (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    task_id TEXT REFERENCES tasks(id),
    result TEXT NOT NULL
        CHECK (result IN ('pending','reproduced','not_reproduced','inconclusive')),
    notes TEXT NOT NULL DEFAULT '',
    tested_at TEXT NOT NULL,
    tested_by TEXT NOT NULL
);

CREATE TABLE audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    engagement_id TEXT REFERENCES engagements(id),
    task_id TEXT REFERENCES tasks(id),
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    previous_hash TEXT NOT NULL DEFAULT '',
    event_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_audit_engagement
    ON audit_events(engagement_id, sequence);

CREATE INDEX idx_audit_task
    ON audit_events(task_id, sequence);

CREATE TRIGGER audit_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;

CREATE TRIGGER audit_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;
