-- Somas3c Sentinel schema v5: asset registry provenance.
-- Global canonical inventory in assets (exists). Engagement-specific
-- ownership in scope_assets (exists). Provenance links to scope_assets(id).
-- No discovery, DNS, coverage, pacing or deny-rule tables.

CREATE TABLE asset_provenance (
    id TEXT PRIMARY KEY,
    scope_asset_id TEXT NOT NULL REFERENCES scope_assets(id),
    action TEXT NOT NULL
        CHECK (action IN ('registered','approved','denied','revoked')),
    actor TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.0
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX idx_asset_provenance_scope_asset
    ON asset_provenance(scope_asset_id, created_at);

CREATE TRIGGER asset_provenance_no_update
BEFORE UPDATE ON asset_provenance
BEGIN
    SELECT RAISE(ABORT, 'asset provenance events are append-only');
END;

CREATE TRIGGER asset_provenance_no_delete
BEFORE DELETE ON asset_provenance
BEGIN
    SELECT RAISE(ABORT, 'asset provenance events are append-only');
END;
