package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()

	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func TestOpenCreatesSecureDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "sentinel.db")

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("database permissions are too broad: %o", info.Mode().Perm())
	}

	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm()&0077 != 0 {
		t.Fatalf("database directory permissions are too broad: %o", dirInfo.Mode().Perm())
	}
}

func TestSchemaMigratesAndRequiredTablesExist(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != schemaVersion {
		t.Fatalf("schema version = %d, want %d", version, schemaVersion)
	}

	tables := []string{
		"engagements",
		"authorizations",
		"assets",
		"asset_relationships",
		"scope_assets",
		"scope_asset_ports",
		"tasks",
		"task_scope_assets",
		"hypotheses",
		"observations",
		"worker_runs",
		"tool_invocations",
		"findings",
		"evidence_objects",
		"finding_evidence",
		"retests",
		"audit_events",
	}

	for _, table := range tables {
		var count int
		err := s.db.QueryRowContext(ctx,
			"SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
			table,
		).Scan(&count)
		if err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("required table %q is missing", table)
		}
	}
}

func TestForeignKeysEnabled(t *testing.T) {
	s := openTestStore(t)

	var enabled int
	if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 1 {
		t.Fatal("SQLite foreign-key enforcement is disabled")
	}

	_, err := s.db.Exec(`
        INSERT INTO scope_assets
            (id, engagement_id, asset_id, source, created_at)
        VALUES
            ('scope-invalid', 'missing-engagement', 'missing-asset', 'manual', '2026-12-05T00:00:00Z')
    `)
	if err == nil {
		t.Fatal("expected foreign-key violation")
	}
}

func TestAuditEventsAreAppendOnly(t *testing.T) {
	s := openTestStore(t)

	_, err := s.db.Exec(`
        INSERT INTO audit_events
            (event_id, actor_type, actor_id, action, object_type,
             object_id, outcome, details_json, event_hash, created_at)
        VALUES
            ('event-test', 'operator', 'test', 'test.insert',
             'test', 'object-1', 'recorded', '{}', 'hash-test',
             '2026-12-05T00:00:00Z')
    `)
	if err != nil {
		t.Fatalf("insert audit event: %v", err)
	}

	if _, err := s.db.Exec(
		"UPDATE audit_events SET outcome = 'changed' WHERE event_id = 'event-test'",
	); err == nil {
		t.Fatal("audit UPDATE unexpectedly succeeded")
	}

	if _, err := s.db.Exec(
		"DELETE FROM audit_events WHERE event_id = 'event-test'",
	); err == nil {
		t.Fatal("audit DELETE unexpectedly succeeded")
	}
}
