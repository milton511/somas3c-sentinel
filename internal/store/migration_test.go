package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestSchemaMigratesV1ToV3(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-v1.db")

	// Construct a genuine v1 database, as if it came from an earlier
	// Sentinel release.
	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open legacy database: %v", err)
	}

	schema, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		t.Fatalf("read v1 schema: %v", err)
	}

	if _, err := legacyDB.ExecContext(ctx, string(schema)); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("create v1 schema: %v", err)
	}

	if _, err := legacyDB.ExecContext(ctx, "PRAGMA user_version = 1"); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("set v1 schema version: %v", err)
	}

	if err := legacyDB.Close(); err != nil {
		t.Fatalf("close legacy database: %v", err)
	}

	// Open must apply the missing v2 and v3 migrations.
	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade v1 database: %v", err)
	}
	defer s.Close()

	var version int
	if err := s.db.QueryRowContext(
		ctx, "PRAGMA user_version",
	).Scan(&version); err != nil {
		t.Fatalf("read upgraded schema version: %v", err)
	}
	if version != schemaVersion {
		t.Fatalf("schema version = %d, want %d", version, schemaVersion)
	}

	var enabled, killSwitch int
	err = s.db.QueryRowContext(ctx, `
                SELECT execution_enabled, kill_switch_active
                FROM execution_control
                WHERE singleton_id = 1
        `).Scan(&enabled, &killSwitch)
	if err != nil {
		t.Fatalf("read execution defaults: %v", err)
	}
	if enabled != 0 {
		t.Fatalf("execution_enabled = %d, want 0", enabled)
	}
	if killSwitch != 0 {
		t.Fatalf("kill_switch_active = %d, want 0", killSwitch)
	}

	requiredColumns := map[string]bool{
		"worker_id":              false,
		"lease_token_hash":       false,
		"lease_expires_at":       false,
		"heartbeat_at":           false,
		"cancel_requested_at":    false,
		"cancel_acknowledged_at": false,
		"cancellation_reason":    false,
		"request_budget":         false,
		"requests_used":          false,
	}

	rows, err := s.db.QueryContext(ctx, "PRAGMA table_info(worker_runs)")
	if err != nil {
		t.Fatalf("inspect worker_runs columns: %v", err)
	}

	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString

		if err := rows.Scan(
			&cid, &name, &dataType,
			&notNull, &defaultValue, &primaryKey,
		); err != nil {
			_ = rows.Close()
			t.Fatalf("scan worker_runs column: %v", err)
		}

		if _, exists := requiredColumns[name]; exists {
			requiredColumns[name] = true
		}
	}

	if err := rows.Err(); err != nil {
		_ = rows.Close()
		t.Fatalf("iterate worker_runs columns: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close worker_runs column rows: %v", err)
	}

	for name, found := range requiredColumns {
		if !found {
			t.Errorf("worker_runs is missing column %q", name)
		}
	}

	var indexCount int
	err = s.db.QueryRowContext(ctx, `
                SELECT COUNT(*)
                FROM sqlite_master
                WHERE type = 'index'
                  AND name = 'idx_worker_runs_one_active_per_task'
        `).Scan(&indexCount)
	if err != nil {
		t.Fatalf("check active-run unique index: %v", err)
	}
	if indexCount != 1 {
		t.Fatal("active worker-run uniqueness index was not created")
	}

	var reservationTableCount int
	err = s.db.QueryRowContext(ctx, `
                SELECT COUNT(*)
                FROM sqlite_master
                WHERE type = 'table'
                  AND name = 'request_reservations'
        `).Scan(&reservationTableCount)
	if err != nil {
		t.Fatalf("check request_reservations table: %v", err)
	}
	if reservationTableCount != 1 {
		t.Fatal("request_reservations table was not created")
	}

	// Verify the execution-control table exists after migration.
	var executionControlCount int
	err = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM sqlite_master
		WHERE type = 'table'
		  AND name = 'execution_control'
	`).Scan(&executionControlCount)
	if err != nil {
		t.Fatalf("check execution_control table: %v", err)
	}
	if executionControlCount != 1 {
		t.Fatal("execution_control table was not created")
	}

	// Foreign-key enforcement is connection-specific in SQLite.
	var foreignKeysEnabled int
	if err := s.db.QueryRowContext(
		ctx, "PRAGMA foreign_keys",
	).Scan(&foreignKeysEnabled); err != nil {
		t.Fatalf("check foreign-key enforcement: %v", err)
	}
	if foreignKeysEnabled != 1 {
		t.Fatalf("foreign_keys = %d, want 1", foreignKeysEnabled)
	}

	// Verify both expected request-reservation relationships.
	wantForeignKeys := map[string]string{
		"worker_run_id": "worker_runs",
		"engagement_id": "engagements",
	}
	rows, err = s.db.QueryContext(
		ctx, "PRAGMA foreign_key_list(request_reservations)",
	)
	if err != nil {
		t.Fatalf("inspect request_reservations foreign keys: %v", err)
	}

	for rows.Next() {
		var id, seq int
		var table, from, to, onUpdate, onDelete, match string

		if err := rows.Scan(
			&id, &seq, &table, &from, &to,
			&onUpdate, &onDelete, &match,
		); err != nil {
			_ = rows.Close()
			t.Fatalf("scan request_reservations foreign key: %v", err)
		}

		if expectedTable, exists := wantForeignKeys[from]; exists {
			if table != expectedTable {
				_ = rows.Close()
				t.Errorf(
					"foreign key %s references %s, want %s",
					from, table, expectedTable,
				)
			} else {
				delete(wantForeignKeys, from)
			}
		}
	}

	if err := rows.Err(); err != nil {
		_ = rows.Close()
		t.Fatalf("iterate request_reservations foreign keys: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close foreign-key rows: %v", err)
	}

	for column, table := range wantForeignKeys {
		t.Errorf(
			"missing foreign key: request_reservations.%s -> %s",
			column, table,
		)
	}

	// Verify there are no existing referential-integrity violations.
	fkRows, err := s.db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		t.Fatalf("run foreign_key_check: %v", err)
	}
	if fkRows.Next() {
		var table string
		var rowID sql.NullInt64
		var parent string
		var foreignKeyID int

		if err := fkRows.Scan(&table, &rowID, &parent, &foreignKeyID); err != nil {
			_ = fkRows.Close()
			t.Fatalf("scan foreign-key violation: %v", err)
		}

		_ = fkRows.Close()
		t.Fatalf(
			"foreign-key violation: table=%s rowid=%v parent=%s fk=%d",
			table, rowID, parent, foreignKeyID,
		)
	}
	if err := fkRows.Err(); err != nil {
		_ = fkRows.Close()
		t.Fatalf("iterate foreign_key_check: %v", err)
	}
	if err := fkRows.Close(); err != nil {
		t.Fatalf("close foreign_key_check rows: %v", err)
	}

	// Run SQLite's database integrity check after migration.
	var integrity string
	if err := s.db.QueryRowContext(
		ctx, "PRAGMA quick_check",
	).Scan(&integrity); err != nil {
		t.Fatalf("run SQLite quick_check: %v", err)
	}
	if integrity != "ok" {
		t.Fatalf("SQLite quick_check = %q, want %q", integrity, "ok")
	}
}

func TestFreshDatabaseHasExecutionDisabled(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	var enabled, killSwitch int
	err := s.db.QueryRowContext(ctx, `
                SELECT execution_enabled, kill_switch_active
                FROM execution_control
                WHERE singleton_id = 1
        `).Scan(&enabled, &killSwitch)
	if err != nil {
		t.Fatalf("read fresh execution control: %v", err)
	}

	if enabled != 0 || killSwitch != 0 {
		t.Fatalf(
			"fresh execution control = enabled:%d kill_switch:%d; want 0,0",
			enabled,
			killSwitch,
		)
	}
}

func TestSchemaMigrationFailureRollsBackAndCanRecover(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "migration-recovery.db")

	// Construct a genuine v1 database.
	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open legacy database: %v", err)
	}

	schema, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		_ = legacyDB.Close()
		t.Fatalf("read v1 schema: %v", err)
	}

	if _, err := legacyDB.ExecContext(ctx, string(schema)); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("create v1 schema: %v", err)
	}

	if _, err := legacyDB.ExecContext(ctx, "PRAGMA user_version = 1"); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("set v1 schema version: %v", err)
	}

	// Force migration 002 to fail after its table creation, column
	// alterations, and first index creation have already been attempted.
	// The conflicting index is deliberately created before the migration.
	if _, err := legacyDB.ExecContext(ctx, `
		CREATE INDEX idx_worker_runs_lease_expiry
		ON worker_runs(status)
	`); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("create conflicting index: %v", err)
	}

	if err := legacyDB.Close(); err != nil {
		t.Fatalf("close legacy database: %v", err)
	}

	// The migration must fail rather than silently accepting the conflict.
	if migrated, err := Open(path); err == nil {
		_ = migrated.Close()
		t.Fatal("Open succeeded despite the deliberate migration conflict")
	}

	// Inspect the failed database without invoking automatic migrations.
	checkDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("reopen database after failed migration: %v", err)
	}

	var version int
	if err := checkDB.QueryRowContext(
		ctx, "PRAGMA user_version",
	).Scan(&version); err != nil {
		_ = checkDB.Close()
		t.Fatalf("read version after failed migration: %v", err)
	}
	if version != 1 {
		_ = checkDB.Close()
		t.Fatalf("schema version after failed migration = %d, want 1", version)
	}

	var executionControlCount int
	if err := checkDB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'execution_control'
	`).Scan(&executionControlCount); err != nil {
		_ = checkDB.Close()
		t.Fatalf("check execution_control rollback: %v", err)
	}
	if executionControlCount != 0 {
		_ = checkDB.Close()
		t.Fatal("execution_control survived the failed migration")
	}

	var workerIDColumnCount int
	if err := checkDB.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM pragma_table_info('worker_runs')
		WHERE name = 'worker_id'
	`).Scan(&workerIDColumnCount); err != nil {
		_ = checkDB.Close()
		t.Fatalf("check worker_id rollback: %v", err)
	}
	if workerIDColumnCount != 0 {
		_ = checkDB.Close()
		t.Fatal("worker_id column survived the failed migration")
	}

	var firstIndexCount int
	if err := checkDB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'index'
		  AND name = 'idx_worker_runs_one_active_per_task'
	`).Scan(&firstIndexCount); err != nil {
		_ = checkDB.Close()
		t.Fatalf("check first migration index rollback: %v", err)
	}
	if firstIndexCount != 0 {
		_ = checkDB.Close()
		t.Fatal("first migration index survived the failed transaction")
	}

	// The deliberately conflicting index must still exist.
	var conflictIndexCount int
	if err := checkDB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'index'
		  AND name = 'idx_worker_runs_lease_expiry'
	`).Scan(&conflictIndexCount); err != nil {
		_ = checkDB.Close()
		t.Fatalf("check conflicting index: %v", err)
	}
	if conflictIndexCount != 1 {
		_ = checkDB.Close()
		t.Fatal("deliberate conflicting index is missing")
	}

	// Remove the conflict and retry the upgrade.
	if _, err := checkDB.ExecContext(
		ctx, "DROP INDEX idx_worker_runs_lease_expiry",
	); err != nil {
		_ = checkDB.Close()
		t.Fatalf("remove migration conflict: %v", err)
	}

	if err := checkDB.Close(); err != nil {
		t.Fatalf("close recovery database: %v", err)
	}

	recovered, err := Open(path)
	if err != nil {
		t.Fatalf("retry migration after removing conflict: %v", err)
	}
	defer recovered.Close()

	if err := recovered.db.QueryRowContext(
		ctx, "PRAGMA user_version",
	).Scan(&version); err != nil {
		t.Fatalf("read recovered schema version: %v", err)
	}
	if version != schemaVersion {
		t.Fatalf("recovered schema version = %d, want %d", version, schemaVersion)
	}

	var integrity string
	if err := recovered.db.QueryRowContext(
		ctx, "PRAGMA quick_check",
	).Scan(&integrity); err != nil {
		t.Fatalf("check recovered database integrity: %v", err)
	}
	if integrity != "ok" {
		t.Fatalf("recovered database quick_check = %q, want ok", integrity)
	}
}

func TestSchemaMigratesV3ToV4(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-v3.db")

	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open legacy database: %v", err)
	}

	schema, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		_ = legacyDB.Close()
		t.Fatalf("read v1 schema: %v", err)
	}
	if _, err := legacyDB.ExecContext(ctx, string(schema)); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("create v1 schema: %v", err)
	}

	for _, file := range []string{
		"migrations/002_execution_control.sql",
		"migrations/003_request_reservations.sql",
	} {
		script, err := schemaFS.ReadFile(file)
		if err != nil {
			_ = legacyDB.Close()
			t.Fatalf("read migration %s: %v", file, err)
		}
		if _, err := legacyDB.ExecContext(ctx, string(script)); err != nil {
			_ = legacyDB.Close()
			t.Fatalf("apply migration %s: %v", file, err)
		}
	}

	if _, err := legacyDB.ExecContext(ctx, "PRAGMA user_version = 3"); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("set v3 schema version: %v", err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatalf("close legacy database: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade v3 database: %v", err)
	}
	defer s.Close()

	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatalf("read upgraded schema version: %v", err)
	}
	if version != schemaVersion {
		t.Fatalf("schema version = %d, want %d", version, schemaVersion)
	}

	for _, table := range []string{"engagement_request_budgets", "budget_grants"} {
		var count int
		if err := s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM sqlite_master
			WHERE type = 'table' AND name = ?
		`, table).Scan(&count); err != nil {
			t.Fatalf("check table %s: %v", table, err)
		}
		if count != 1 {
			t.Fatalf("table %s was not created by migration v4", table)
		}
	}

	// Budget tables must default to an empty state with no caps or grants.
	var grantCount int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM budget_grants").Scan(&grantCount); err != nil {
		t.Fatalf("count budget_grants: %v", err)
	}
	if grantCount != 0 {
		t.Fatalf("budget_grants = %d, want 0 on a fresh v4 database", grantCount)
	}

	var capCount int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM engagement_request_budgets").Scan(&capCount); err != nil {
		t.Fatalf("count engagement_request_budgets: %v", err)
	}
	if capCount != 0 {
		t.Fatalf("engagement_request_budgets = %d, want 0 on a fresh v4 database", capCount)
	}
}
