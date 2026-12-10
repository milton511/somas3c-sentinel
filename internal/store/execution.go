package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrExecutionDisabled = errors.New("execution is disabled")
	ErrKillSwitchActive  = errors.New("execution kill switch is active")
	ErrNoQueuedTask      = errors.New("no eligible queued task is available")
)

type ExecutionControl struct {
	ExecutionEnabled bool
	KillSwitchActive bool
	KillSwitchReason string
	UpdatedBy        string
	UpdatedAt        string
}

type WorkerClaim struct {
	RunID           string
	TaskID          string
	EngagementID    string
	AuthorizationID string
	Title           string
	Phase           string
	ScopeAssetIDs   []string
	WorkerID        string
	WorkerType      string
	WorkerVersion   string
	LeaseToken      string
	LeaseExpiresAt  string
	RequestBudget   int
}

func (s *Store) GetExecutionControl(ctx context.Context) (ExecutionControl, error) {
	var result ExecutionControl
	var enabled, killSwitch int

	err := s.db.QueryRowContext(ctx, `
		SELECT
			execution_enabled,
			kill_switch_active,
			kill_switch_reason,
			updated_by,
			updated_at
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(
		&enabled,
		&killSwitch,
		&result.KillSwitchReason,
		&result.UpdatedBy,
		&result.UpdatedAt,
	)
	if err != nil {
		return result, fmt.Errorf("read execution control: %w", err)
	}

	result.ExecutionEnabled = enabled == 1
	result.KillSwitchActive = killSwitch == 1
	return result, nil
}

func (s *Store) SetExecutionEnabled(
	ctx context.Context,
	actor string,
	enabled bool,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	actor = strings.TrimSpace(actor)

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return fmt.Errorf("begin execution-control update: %w", err)
	}
	defer tx.Rollback()

	var killSwitch int
	if err := tx.QueryRowContext(ctx, `
		SELECT kill_switch_active
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(&killSwitch); err != nil {
		return fmt.Errorf("read kill-switch state: %w", err)
	}

	if enabled && killSwitch == 1 {
		return ErrKillSwitchActive
	}

	value := 0
	action := "execution.disable"
	outcome := "disabled"
	if enabled {
		value = 1
		action = "execution.enable"
		outcome = "enabled"
	}

	nowText := timestamp(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `
		UPDATE execution_control
		SET execution_enabled = ?,
		    updated_by = ?,
		    updated_at = ?
		WHERE singleton_id = 1
	`, value, actor, nowText)
	if err != nil {
		return fmt.Errorf("update execution control: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check execution-control update: %w", err)
	}
	if changed != 1 {
		return errors.New("execution-control record is missing")
	}

	if err := appendAuditTx(
		ctx, tx,
		"", "",
		"operator", actor,
		action,
		"execution_control", "global", outcome,
		map[string]any{"execution_enabled": enabled},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit execution-control update: %w", err)
	}
	return nil
}

type activeWorkerRun struct {
	runID        string
	taskID       string
	engagementID string
	workerID     string
}

func (s *Store) ActivateKillSwitch(
	ctx context.Context,
	actor string,
	reason string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("kill-switch reason", reason); err != nil {
		return err
	}

	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)

	if len(reason) > 1000 {
		return errors.New("kill-switch reason cannot exceed 1000 bytes")
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return fmt.Errorf("begin kill-switch activation: %w", err)
	}
	defer tx.Rollback()

	nowText := timestamp(time.Now().UTC())

	result, err := tx.ExecContext(ctx, `
		UPDATE execution_control
		SET execution_enabled = 0,
		    kill_switch_active = 1,
		    kill_switch_reason = ?,
		    updated_by = ?,
		    updated_at = ?
		WHERE singleton_id = 1
	`, reason, actor, nowText)
	if err != nil {
		return fmt.Errorf("activate kill switch: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check kill-switch activation: %w", err)
	}
	if changed != 1 {
		return errors.New("execution-control record is missing")
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT wr.id, wr.task_id, t.engagement_id, wr.worker_id
		FROM worker_runs wr
		JOIN tasks t ON t.id = wr.task_id
		WHERE wr.status IN ('claimed', 'running')
		ORDER BY wr.started_at, wr.id
	`)
	if err != nil {
		return fmt.Errorf("find active worker runs: %w", err)
	}

	var active []activeWorkerRun
	for rows.Next() {
		var item activeWorkerRun
		if err := rows.Scan(
			&item.runID,
			&item.taskID,
			&item.engagementID,
			&item.workerID,
		); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read active worker run: %w", err)
		}
		active = append(active, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate active worker runs: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close active worker runs: %w", err)
	}

	signalled := 0
	for _, item := range active {
		update, err := tx.ExecContext(ctx, `
			UPDATE worker_runs
			SET status = 'cancel_requested',
			    cancel_requested_at = ?,
			    cancellation_reason = ?
			WHERE id = ?
			  AND status IN ('claimed', 'running')
		`, nowText, reason, item.runID)
		if err != nil {
			return fmt.Errorf("request worker cancellation %s: %w", item.runID, err)
		}

		count, err := update.RowsAffected()
		if err != nil {
			return fmt.Errorf("check worker cancellation request: %w", err)
		}
		if count != 1 {
			continue
		}

		signalled++

		if err := appendAuditTx(
			ctx, tx,
			item.engagementID, item.taskID,
			"operator", actor,
			"worker.cancel_requested",
			"worker_run", item.runID, "requested",
			map[string]any{
				"worker_id": item.workerID,
				"reason":    reason,
			},
		); err != nil {
			return err
		}
	}

	if err := appendAuditTx(
		ctx, tx,
		"", "",
		"operator", actor,
		"execution.kill_switch.activate",
		"execution_control", "global", "active",
		map[string]any{
			"reason":                   reason,
			"active_workers_signalled": signalled,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit kill-switch activation: %w", err)
	}
	return nil
}

func (s *Store) ClearKillSwitch(
	ctx context.Context,
	actor string,
	reason string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("clear reason", reason); err != nil {
		return err
	}

	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)

	if len(reason) > 1000 {
		return errors.New("clear reason cannot exceed 1000 bytes")
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return fmt.Errorf("begin kill-switch reset: %w", err)
	}
	defer tx.Rollback()

	var active int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM worker_runs
		WHERE status IN ('claimed', 'running', 'cancel_requested')
	`).Scan(&active); err != nil {
		return fmt.Errorf("check active worker runs: %w", err)
	}

	if active != 0 {
		return fmt.Errorf(
			"cannot clear kill switch while %d worker run(s) remain active or cancellation-pending",
			active,
		)
	}

	var killSwitch int
	if err := tx.QueryRowContext(ctx, `
		SELECT kill_switch_active
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(&killSwitch); err != nil {
		return fmt.Errorf("read kill-switch state: %w", err)
	}
	if killSwitch != 1 {
		return errors.New("kill switch is not active")
	}

	nowText := timestamp(time.Now().UTC())
	_, err = tx.ExecContext(ctx, `
		UPDATE execution_control
		SET kill_switch_active = 0,
		    kill_switch_reason = '',
		    execution_enabled = 0,
		    updated_by = ?,
		    updated_at = ?
		WHERE singleton_id = 1
	`, actor, nowText)
	if err != nil {
		return fmt.Errorf("clear kill switch: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx,
		"", "",
		"operator", actor,
		"execution.kill_switch.clear",
		"execution_control", "global", "cleared",
		map[string]any{
			"reason":                     reason,
			"execution_remains_disabled": true,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit kill-switch reset: %w", err)
	}
	return nil
}

func (s *Store) ClaimNextTask(
	ctx context.Context,
	workerID string,
	workerType string,
	workerVersion string,
	leaseDuration time.Duration,
) (WorkerClaim, error) {
	var claim WorkerClaim

	if err := requireText("worker ID", workerID); err != nil {
		return claim, err
	}
	if err := requireText("worker type", workerType); err != nil {
		return claim, err
	}
	if err := requireText("worker version", workerVersion); err != nil {
		return claim, err
	}

	workerID = strings.TrimSpace(workerID)
	workerType = strings.TrimSpace(workerType)
	workerVersion = strings.TrimSpace(workerVersion)

	if len(workerID) > 128 || len(workerType) > 64 || len(workerVersion) > 64 {
		return claim, errors.New("worker identity field exceeds its length limit")
	}
	if leaseDuration < 15*time.Second || leaseDuration > 5*time.Minute {
		return claim, errors.New("worker lease duration must be between 15 seconds and 5 minutes")
	}

	// The initial scheduler is intentionally database-only.
	// No worker may receive permission to make network requests.
	const requestBudget = 0

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return claim, fmt.Errorf("generate worker lease token: %w", err)
	}
	leaseToken := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(leaseToken))

	runID, err := newID("run")
	if err != nil {
		return claim, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return claim, fmt.Errorf("begin worker claim: %w", err)
	}
	defer tx.Rollback()

	var enabled, killSwitch int
	if err := tx.QueryRowContext(ctx, `
		SELECT execution_enabled, kill_switch_active
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(&enabled, &killSwitch); err != nil {
		return claim, fmt.Errorf("read execution gate: %w", err)
	}

	if killSwitch == 1 {
		return claim, ErrKillSwitchActive
	}
	if enabled != 1 {
		return claim, ErrExecutionDisabled
	}

	now := time.Now().UTC()
	nowText := timestamp(now)
	leaseExpiresAt := timestamp(now.Add(leaseDuration))

	// Candidates must belong to active engagements and have at least one
	// approved scope asset, with no unapproved or cross-engagement scope.
	// Authorization dates are parsed and revalidated below in Go.
	err = tx.QueryRowContext(ctx, `
		SELECT
			t.id,
			t.engagement_id,
			t.authorization_id,
			t.title,
			t.phase
		FROM tasks t
		JOIN engagements e
		  ON e.id = t.engagement_id
		JOIN authorizations a
		  ON a.id = t.authorization_id
		 AND a.engagement_id = t.engagement_id
		WHERE t.status = 'queued'
		  AND e.status = 'active'
		  AND a.status = 'approved'
		  AND t.phase IN (
			'recon',
			'enumeration',
			'vulnerability_assessment',
			'validation',
			'cleanup',
			'reporting',
			'retest'
		  )
		  AND EXISTS (
			SELECT 1
			FROM task_scope_assets tsa
			JOIN scope_assets sa ON sa.id = tsa.scope_asset_id
			WHERE tsa.task_id = t.id
			  AND sa.engagement_id = t.engagement_id
			  AND sa.status = 'approved'
		  )
		  AND NOT EXISTS (
			SELECT 1
			FROM task_scope_assets tsa
			JOIN scope_assets sa ON sa.id = tsa.scope_asset_id
			WHERE tsa.task_id = t.id
			  AND (
				sa.engagement_id <> t.engagement_id
				OR sa.status <> 'approved'
			  )
		  )
		  AND NOT EXISTS (
			SELECT 1
			FROM worker_runs wr
			WHERE wr.task_id = t.id
			  AND wr.status IN ('claimed', 'running', 'cancel_requested')
		  )
		ORDER BY t.priority DESC, t.created_at ASC, t.id ASC
		LIMIT 1
	`).Scan(
		&claim.TaskID,
		&claim.EngagementID,
		&claim.AuthorizationID,
		&claim.Title,
		&claim.Phase,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return claim, ErrNoQueuedTask
	}
	if err != nil {
		return claim, fmt.Errorf("select queued task: %w", err)
	}

	if err := validateTaskAuthorizationTx(
		ctx, tx, claim.EngagementID, claim.AuthorizationID, now,
	); err != nil {
		return claim, fmt.Errorf("worker claim authorization check failed: %w", err)
	}

	var totalScopes, approvedScopes int
	err = tx.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(
				CASE
					WHEN sa.engagement_id = ?
					 AND sa.status = 'approved'
					THEN 1 ELSE 0
				END
			), 0)
		FROM task_scope_assets tsa
		JOIN scope_assets sa ON sa.id = tsa.scope_asset_id
		WHERE tsa.task_id = ?
	`, claim.EngagementID, claim.TaskID).Scan(
		&totalScopes,
		&approvedScopes,
	)
	if err != nil {
		return claim, fmt.Errorf("revalidate worker task scope: %w", err)
	}
	if totalScopes == 0 || totalScopes != approvedScopes {
		return claim, errors.New("worker claim rejected: assigned scope is missing or no longer approved")
	}

	result, err := tx.ExecContext(ctx, `
		UPDATE tasks
		SET status = 'running',
		    updated_at = ?
		WHERE id = ?
		  AND status = 'queued'
	`, nowText, claim.TaskID)
	if err != nil {
		return claim, fmt.Errorf("claim task state: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return claim, fmt.Errorf("check task claim: %w", err)
	}
	if changed != 1 {
		return claim, errors.New("task was claimed concurrently; retry the scheduler")
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO worker_runs (
			id,
			task_id,
			worker_type,
			worker_version,
			status,
			started_at,
			resource_usage_json,
			worker_id,
			lease_token_hash,
			lease_expires_at,
			heartbeat_at,
			request_budget,
			requests_used
		) VALUES (?, ?, ?, ?, 'claimed', ?, '{}', ?, ?, ?, ?, ?, 0)
	`,
		runID,
		claim.TaskID,
		workerType,
		workerVersion,
		nowText,
		workerID,
		hex.EncodeToString(tokenHash[:]),
		leaseExpiresAt,
		nowText,
		requestBudget,
	)
	if err != nil {
		return claim, fmt.Errorf("create worker run: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT scope_asset_id
		FROM task_scope_assets
		WHERE task_id = ?
		ORDER BY scope_asset_id
	`, claim.TaskID)
	if err != nil {
		return claim, fmt.Errorf("read claimed task scope: %w", err)
	}

	claim.ScopeAssetIDs = make([]string, 0, totalScopes)
	for rows.Next() {
		var scopeID string
		if err := rows.Scan(&scopeID); err != nil {
			_ = rows.Close()
			return claim, fmt.Errorf("read claimed scope asset: %w", err)
		}
		claim.ScopeAssetIDs = append(claim.ScopeAssetIDs, scopeID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return claim, fmt.Errorf("iterate claimed scope assets: %w", err)
	}
	if err := rows.Close(); err != nil {
		return claim, fmt.Errorf("close claimed scope assets: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx,
		claim.EngagementID, claim.TaskID,
		"worker", workerID,
		"worker.claim",
		"worker_run", runID, "claimed",
		map[string]any{
			"worker_type":      workerType,
			"worker_version":   workerVersion,
			"lease_expires_at": leaseExpiresAt,
			"request_budget":   requestBudget,
		},
	); err != nil {
		return claim, err
	}

	if err := tx.Commit(); err != nil {
		return claim, fmt.Errorf("commit worker claim: %w", err)
	}

	claim.RunID = runID
	claim.WorkerID = workerID
	claim.WorkerType = workerType
	claim.WorkerVersion = workerVersion
	claim.LeaseToken = leaseToken
	claim.LeaseExpiresAt = leaseExpiresAt
	claim.RequestBudget = requestBudget

	return claim, nil
}
