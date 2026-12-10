package store

import (
	"context"
	"errors"
	"fmt"
)

type HealthSnapshot struct {
	SchemaVersion         int    `json:"schema_version"`
	SQLiteCheck           string `json:"sqlite_check"`
	Engagements           int64  `json:"engagements"`
	ActiveEngagements     int64  `json:"active_engagements"`
	PendingAuthorizations int64  `json:"pending_authorizations"`
	ApprovedScopeAssets   int64  `json:"approved_scope_assets"`
	Tasks                 int64  `json:"tasks"`
	Findings              int64  `json:"findings"`
	EvidenceObjects       int64  `json:"evidence_objects"`
	AuditEvents           int64  `json:"audit_events"`
}

// Health checks SQLite integrity and returns a read-only summary of the
// control-plane records. It does not execute network requests.
func (s *Store) Health(ctx context.Context) (HealthSnapshot, error) {
	var result HealthSnapshot

	if s == nil || s.db == nil {
		return result, errors.New("database is not open")
	}

	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").
		Scan(&result.SchemaVersion); err != nil {
		return result, fmt.Errorf("read schema version: %w", err)
	}

	if err := s.db.QueryRowContext(ctx, "PRAGMA quick_check").
		Scan(&result.SQLiteCheck); err != nil {
		return result, fmt.Errorf("SQLite quick check: %w", err)
	}
	if result.SQLiteCheck != "ok" {
		return result, fmt.Errorf("SQLite integrity check reported: %s", result.SQLiteCheck)
	}

	const query = `
		SELECT
			(SELECT COUNT(*) FROM engagements),
			(SELECT COUNT(*) FROM engagements WHERE status = 'active'),
			(SELECT COUNT(*) FROM authorizations WHERE status = 'pending'),
			(SELECT COUNT(*) FROM scope_assets WHERE status = 'approved'),
			(SELECT COUNT(*) FROM tasks),
			(SELECT COUNT(*) FROM findings),
			(SELECT COUNT(*) FROM evidence_objects),
			(SELECT COUNT(*) FROM audit_events)
	`

	if err := s.db.QueryRowContext(ctx, query).Scan(
		&result.Engagements,
		&result.ActiveEngagements,
		&result.PendingAuthorizations,
		&result.ApprovedScopeAssets,
		&result.Tasks,
		&result.Findings,
		&result.EvidenceObjects,
		&result.AuditEvents,
	); err != nil {
		return result, fmt.Errorf("read control-plane summary: %w", err)
	}

	return result, nil
}
