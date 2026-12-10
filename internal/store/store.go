package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql migrations/*.sql
var schemaFS embed.FS

const schemaVersion = 7

var sqlitePragmas = []string{
	"PRAGMA foreign_keys = ON",
	"PRAGMA journal_mode = WAL",
	"PRAGMA synchronous = FULL",
	"PRAGMA busy_timeout = 5000",
	"PRAGMA trusted_schema = OFF",
	"PRAGMA secure_delete = ON",
}

type Store struct {
	db *sql.DB

	// gateDB is a separate connection pool whose transactions begin with
	// BEGIN IMMEDIATE. The final network gate holds one of these write
	// transactions only for the duration of the TCP connect. Because SQLite
	// permits a single writer, any policy mutation that writes to the same
	// database cannot commit between the gate's last validation and the
	// completed connect. Keeping this mode off the main pool avoids turning
	// ordinary read-only transactions into writers.
	gateDB *sql.DB

	// testOnlyAllowLoopback permits loopback addresses through the final
	// policy gate for integration tests only. It is never set to true in
	// production code paths, so production hard-blocked address validation
	// (including loopback) is unchanged.
	testOnlyAllowLoopback bool

	path string
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path is required")
	}

	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}

	dir := filepath.Dir(absolute)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, fmt.Errorf("secure database directory: %w", err)
	}

	if info, err := os.Lstat(absolute); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("database path must be a regular file, not a symlink or special file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect database path: %w", err)
	}

	file, err := os.OpenFile(absolute, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("create database file: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return nil, fmt.Errorf("secure database file: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close database file: %w", err)
	}

	db, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, fmt.Errorf("open SQLite: %w", err)
	}

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	s := &Store{db: db, path: absolute}
	fail := func(err error) (*Store, error) {
		if s.gateDB != nil {
			_ = s.gateDB.Close()
		}
		_ = db.Close()
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		return fail(fmt.Errorf("ping SQLite: %w", err))
	}

	if err := configureSQLite(ctx, db); err != nil {
		return fail(err)
	}

	if err := s.migrate(ctx); err != nil {
		return fail(err)
	}

	gateDB, err := openExecutionGateDB(ctx, absolute)
	if err != nil {
		return fail(err)
	}
	s.gateDB = gateDB

	return s, nil
}

func configureSQLite(ctx context.Context, db *sql.DB) error {
	for _, pragma := range sqlitePragmas {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return fmt.Errorf("configure SQLite (%s): %w", pragma, err)
		}
	}
	return nil
}

// openExecutionGateDB opens the dedicated connection used for final-gate and
// policy-mutation transactions. The _txlock=immediate DSN option makes every
// read-write transaction on this pool acquire SQLite's writer lock when the
// transaction begins, rather than on its first write.
func openExecutionGateDB(ctx context.Context, path string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: sqliteFilePath(path)}
	query := u.Query()
	query.Set("_txlock", "immediate")
	u.RawQuery = query.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open execution gate SQLite: %w", err)
	}

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping execution gate SQLite: %w", err)
	}
	if err := configureSQLite(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func sqliteFilePath(path string) string {
	slashed := filepath.ToSlash(path)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return slashed
}

type sqlQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func foreignKeyViolations(
	ctx context.Context,
	queryer sqlQueryer,
) (map[string]struct{}, error) {
	rows, err := queryer.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	violations := make(map[string]struct{})
	for rows.Next() {
		var (
			table  string
			rowID  sql.NullInt64
			parent string
			fkID   int
		)
		if err := rows.Scan(&table, &rowID, &parent, &fkID); err != nil {
			return nil, err
		}
		key := fmt.Sprintf("%s|%d|%s|%d", table, rowID.Int64, parent, fkID)
		violations[key] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return violations, nil
}

func checkNewForeignKeys(
	ctx context.Context,
	queryer sqlQueryer,
	existing map[string]struct{},
) error {
	violations, err := foreignKeyViolations(ctx, queryer)
	if err != nil {
		return err
	}
	for key := range violations {
		if _, wasPresent := existing[key]; wasPresent {
			continue
		}
		return fmt.Errorf("foreign key violation introduced: %s", key)
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) (retErr error) {
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}

	if version < 0 {
		return fmt.Errorf("invalid database schema version: %d", version)
	}
	if version > schemaVersion {
		return fmt.Errorf(
			"database schema version %d is newer than supported version %d",
			version,
			schemaVersion,
		)
	}

	migrations := []struct {
		version int
		file    string
	}{
		{version: 1, file: "schema.sql"},
		{version: 2, file: "migrations/002_execution_control.sql"},
		{version: 3, file: "migrations/003_request_reservations.sql"},
		{version: 4, file: "migrations/004_request_budgets.sql"},
		{version: 5, file: "migrations/005_asset_intelligence.sql"},
		{version: 6, file: "migrations/006_evidence_foundation.sql"},
		{version: 7, file: "migrations/007_evidence_hardening.sql"},
	}

	var existingForeignKeyViolations map[string]struct{}
	foreignKeysDisabled := false
	defer func() {
		if !foreignKeysDisabled {
			return
		}
		if _, err := s.db.ExecContext(
			context.Background(), "PRAGMA foreign_keys = ON",
		); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("restore foreign keys: %w", err))
		}
	}()

	for _, migration := range migrations {
		if version >= migration.version {
			continue
		}

		if version != migration.version-1 {
			return fmt.Errorf(
				"cannot apply schema migration %d after version %d",
				migration.version,
				version,
			)
		}

		script, err := schemaFS.ReadFile(migration.file)
		if err != nil {
			return fmt.Errorf(
				"read schema migration %d: %w",
				migration.version,
				err,
			)
		}

		// The v7 tool-invocation rebuild copies rows while child rows still
		// reference the old table. SQLite cannot defer that constraint across
		// the drop/rename sequence, so disable enforcement for this migration
		// only and validate the result before committing.
		requiresForeignKeysOff := migration.version == 7
		if requiresForeignKeysOff {
			existingForeignKeyViolations, err = foreignKeyViolations(ctx, s.db)
			if err != nil {
				return fmt.Errorf(
					"inspect foreign keys before schema migration %d: %w",
					migration.version,
					err,
				)
			}
			if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
				return fmt.Errorf(
					"disable foreign keys for schema migration %d: %w",
					migration.version,
					err,
				)
			}
			foreignKeysDisabled = true
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf(
				"begin schema migration %d: %w",
				migration.version,
				err,
			)
		}

		if _, err := tx.ExecContext(ctx, string(script)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf(
				"apply schema migration %d: %w",
				migration.version,
				err,
			)
		}

		if requiresForeignKeysOff {
			if err := checkNewForeignKeys(
				ctx, tx, existingForeignKeyViolations,
			); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf(
					"validate schema migration %d foreign keys: %w",
					migration.version,
					err,
				)
			}
		}

		versionSQL := fmt.Sprintf(
			"PRAGMA user_version = %d",
			migration.version,
		)
		if _, err := tx.ExecContext(ctx, versionSQL); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf(
				"record schema version %d: %w",
				migration.version,
				err,
			)
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf(
				"commit schema migration %d: %w",
				migration.version,
				err,
			)
		}

		if requiresForeignKeysOff {
			if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
				return fmt.Errorf(
					"restore foreign keys after schema migration %d: %w",
					migration.version,
					err,
				)
			}
			foreignKeysDisabled = false
		}

		version = migration.version
	}

	if version != schemaVersion {
		return fmt.Errorf(
			"schema migration incomplete: database version %d, expected %d",
			version,
			schemaVersion,
		)
	}

	return nil
}

func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("database is not open")
	}
	return s.db.PingContext(ctx)
}

func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// beginPolicyMutationTx starts an IMMEDIATE write transaction on the execution
// gate connection. Policy mutations acquire SQLite's writer lock before they
// read or modify policy state, so a mutation cannot commit between the final
// connection gate's validation and the completed TCP connect. The caller must
// commit or roll back the returned transaction.
func (s *Store) beginPolicyMutationTx(ctx context.Context) (*sql.Tx, error) {
	if s == nil || s.gateDB == nil {
		return nil, errors.New("database is not open")
	}
	return s.gateDB.BeginTx(ctx, nil)
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.gateDB != nil {
		errs = append(errs, s.gateDB.Close())
	}
	if s.db != nil {
		errs = append(errs, s.db.Close())
	}
	return errors.Join(errs...)
}

// AppendToolAudit records a single tool-execution audit event. It opens a
// write transaction and appends the event through the shared audit chain,
// deriving the outcome from the tool's exit code.
func (s *Store) AppendToolAudit(
	ctx context.Context,
	engagementID, taskID, toolName string,
	exitCode int,
	stdoutDigest string,
	duration time.Duration,
) error {
	if err := requireText("tool name", toolName); err != nil {
		return err
	}

	outcome := "succeeded"
	if exitCode != 0 {
		outcome = "failed"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tool audit transaction: %w", err)
	}
	defer tx.Rollback()

	if err := appendAuditTx(
		ctx, tx, engagementID, taskID, "system", "system",
		"tool.audit", "tool_invocation", toolName, outcome,
		map[string]any{
			"tool_name":     toolName,
			"exit_code":     exitCode,
			"stdout_digest": stdoutDigest,
			"duration_ms":   duration.Milliseconds(),
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tool audit: %w", err)
	}
	return nil
}

// LoadApprovedScopesForEngagement returns the approved scope for an engagement.
// Every adapter MUST call this before executing a tool against a target.
func (s *Store) LoadApprovedScopesForEngagement(ctx context.Context, engagementID string) ([]ApprovedScope, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin scope read: %w", err)
	}
	defer tx.Rollback()

	return loadApprovedScopes(ctx, tx, engagementID)
}
