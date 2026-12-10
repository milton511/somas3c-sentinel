-- Somas3c Sentinel schema v3.
-- Each request-budget allocation receives its own auditable reservation.

CREATE TABLE request_reservations (
    reservation_id TEXT PRIMARY KEY,
    worker_run_id TEXT NOT NULL
        REFERENCES worker_runs(id),
    engagement_id TEXT NOT NULL
        REFERENCES engagements(id),
    status TEXT NOT NULL DEFAULT 'reserved'
        CHECK (status IN ('reserved', 'completed', 'failed')),
    created_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE INDEX idx_request_reservations_worker_run
    ON request_reservations(worker_run_id, created_at);

CREATE INDEX idx_request_reservations_engagement
    ON request_reservations(engagement_id, created_at);
