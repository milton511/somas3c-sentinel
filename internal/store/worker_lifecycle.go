package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidWorkerLease           = errors.New("worker lease credentials are invalid")
	ErrWorkerLeaseExpired           = errors.New("worker lease has expired")
	ErrWorkerRunInactive            = errors.New("worker run is not active")
	ErrCancellationPending          = errors.New("worker cancellation is pending")
	ErrWorkerRequestBudgetExhausted = errors.New("worker request budget is exhausted")
	ErrNoActiveBudgetGrant          = errors.New("no active budget grant for this worker run")
	ErrBudgetGrantExists            = errors.New("worker run already has a budget grant")
	ErrBudgetExceedsCap             = errors.New("budget grant would exceed the engagement request budget cap")
	ErrInvalidBudgetValue           = errors.New("budget must be greater than zero")
	ErrBudgetValueTooLarge          = errors.New("budget exceeds the maximum permitted grant")
	ErrNegativeBudgetCap            = errors.New("request budget cap cannot be negative")
	ErrBudgetCapBelowAllocation     = errors.New("request budget cap is below the engagement cumulative allocation")
)

type WorkerHeartbeatResult struct {
	WorkerRunStatus       string
	CancellationRequested bool
	LeaseExpiresAt        string
}

type workerLeaseState struct {
	RunID           string
	TaskID          string
	EngagementID    string
	WorkerID        string
	Status          string
	TokenHash       string
	LeaseExpiresRaw string
}

func validateWorkerLeaseInputs(workerID, runID, token string) error {
	if err := requireText("worker ID", workerID); err != nil {
		return err
	}
	if err := requireText("worker run ID", runID); err != nil {
		return err
	}
	if len(token) != 64 {
		return ErrInvalidWorkerLease
	}
	if _, err := hex.DecodeString(token); err != nil {
		return ErrInvalidWorkerLease
	}
	return nil
}

func loadAuthenticatedWorkerRunTx(
	ctx context.Context,
	tx *sql.Tx,
	workerID string,
	runID string,
	token string,
	now time.Time,
) (workerLeaseState, error) {
	var state workerLeaseState

	err := tx.QueryRowContext(ctx, `
		SELECT
			wr.id,
			wr.task_id,
			t.engagement_id,
			wr.worker_id,
			wr.status,
			wr.lease_token_hash,
			wr.lease_expires_at
		FROM worker_runs wr
		JOIN tasks t ON t.id = wr.task_id
		WHERE wr.id = ?
	`, runID).Scan(
		&state.RunID,
		&state.TaskID,
		&state.EngagementID,
		&state.WorkerID,
		&state.Status,
		&state.TokenHash,
		&state.LeaseExpiresRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return state, ErrInvalidWorkerLease
		}
		return state, fmt.Errorf("read worker run: %w", err)
	}

	tokenSum := sha256.Sum256([]byte(token))
	expectedHash := hex.EncodeToString(tokenSum[:])

	if state.WorkerID != workerID ||
		subtle.ConstantTimeCompare(
			[]byte(state.TokenHash),
			[]byte(expectedHash),
		) != 1 {
		return state, ErrInvalidWorkerLease
	}

	if state.LeaseExpiresRaw == "" {
		return state, ErrWorkerLeaseExpired
	}

	expiresAt, err := time.Parse(time.RFC3339Nano, state.LeaseExpiresRaw)
	if err != nil {
		return state, fmt.Errorf("parse worker lease expiration: %w", err)
	}
	if !now.Before(expiresAt) {
		return state, ErrWorkerLeaseExpired
	}

	return state, nil
}

func validateLeaseDuration(duration time.Duration) error {
	if duration < 15*time.Second || duration > 5*time.Minute {
		return errors.New("worker lease duration must be between 15 seconds and 5 minutes")
	}
	return nil
}

// workerRequestAuthorization is the minimum identity required to
// revalidate a reserved request at connection time. It contains no raw token.
type workerRequestAuthorization struct {
	WorkerID      string
	RunID         string
	EngagementID  string
	TokenHash     string
	ReservationID string
}

// ReserveWorkerRequest preserves the public API while atomically consuming
// one request-budget unit and creating its reservation record.
func (s *Store) ReserveWorkerRequest(
	ctx context.Context,
	workerID, runID, token, expectedEngagementID string,
) error {
	_, _, err := s.reserveWorkerRequest(
		ctx, workerID, runID, token, expectedEngagementID,
	)
	return err
}

func (s *Store) reserveWorkerRequest(
	ctx context.Context,
	workerID, runID, token, expectedEngagementID string,
) (string, string, error) {
	if err := validateWorkerLeaseInputs(workerID, runID, token); err != nil {
		return "", "", err
	}
	if err := requireText("engagement ID", expectedEngagementID); err != nil {
		return "", "", err
	}

	workerID = strings.TrimSpace(workerID)
	expectedEngagementID = strings.TrimSpace(expectedEngagementID)

	reservationID, err := newID("req")
	if err != nil {
		return "", "", err
	}

	now := time.Now().UTC()
	nowText := now.Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", fmt.Errorf("begin worker request reservation: %w", err)
	}
	defer tx.Rollback()

	state, err := loadAuthenticatedWorkerRunTx(
		ctx, tx, workerID, runID, token, now,
	)
	if err != nil {
		return "", "", err
	}

	if state.EngagementID != expectedEngagementID {
		return "", "", ErrInvalidWorkerLease
	}
	if state.Status != "claimed" && state.Status != "running" {
		return "", "", ErrWorkerRunInactive
	}

	var enabled, killSwitch int
	if err := tx.QueryRowContext(ctx, `
		SELECT execution_enabled, kill_switch_active
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(&enabled, &killSwitch); err != nil {
		return "", "", fmt.Errorf("check execution control: %w", err)
	}

	if killSwitch == 1 {
		return "", "", ErrKillSwitchActive
	}
	if enabled != 1 {
		return "", "", ErrExecutionDisabled
	}

	result, err := tx.ExecContext(ctx, `
		UPDATE worker_runs
		SET requests_used = requests_used + 1
		WHERE id = ?
		  AND worker_id = ?
		  AND lease_token_hash = ?
		  AND status IN ('claimed', 'running')
		  AND lease_expires_at > ?
		  AND requests_used < request_budget
	`, state.RunID, workerID, state.TokenHash, nowText)
	if err != nil {
		return "", "", fmt.Errorf("consume worker request budget: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return "", "", fmt.Errorf("check request reservation: %w", err)
	}
	if changed != 1 {
		var budget, used int
		err := tx.QueryRowContext(ctx, `
			SELECT request_budget, requests_used
			FROM worker_runs
			WHERE id = ?
		`, state.RunID).Scan(&budget, &used)
		if err != nil {
			return "", "", fmt.Errorf("inspect worker request budget: %w", err)
		}
		if used >= budget {
			return "", "", ErrWorkerRequestBudgetExhausted
		}
		return "", "", ErrWorkerRunInactive
	}

	// The reservation record and budget increment commit together.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO request_reservations (
			reservation_id, worker_run_id, engagement_id,
			status, created_at
		) VALUES (?, ?, ?, 'reserved', ?)
	`, reservationID, state.RunID, state.EngagementID, nowText); err != nil {
		return "", "", fmt.Errorf("create request reservation: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx,
		state.EngagementID, state.TaskID,
		"worker", workerID,
		"worker.request_reserved",
		"request_reservation", reservationID, state.Status,
		map[string]any{
			"worker_run_id":           state.RunID,
			"request_budget_reserved": 1,
			"reservation_time":        nowText,
		},
	); err != nil {
		return "", "", fmt.Errorf("audit worker request reservation: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return "", "", fmt.Errorf("commit worker request reservation: %w", err)
	}

	return reservationID, state.TokenHash, nil
}

// validateWorkerRequestReservationTx checks the exact reservation and
// reauthenticates its worker lease inside the connection-time transaction.
func validateWorkerRequestReservationTx(
	ctx context.Context,
	tx *sql.Tx,
	auth *workerRequestAuthorization,
	now time.Time,
) error {
	if auth == nil ||
		auth.WorkerID == "" ||
		auth.RunID == "" ||
		auth.EngagementID == "" ||
		auth.ReservationID == "" ||
		auth.TokenHash == "" {
		return ErrInvalidWorkerLease
	}

	var workerID, status, storedHash, engagementID string
	var leaseExpires sql.NullString
	var reservationStatus, reservationRunID, reservationEngagementID string

	err := tx.QueryRowContext(ctx, `
		SELECT
			wr.worker_id,
			wr.status,
			wr.lease_token_hash,
			wr.lease_expires_at,
			t.engagement_id,
			rr.status,
			rr.worker_run_id,
			rr.engagement_id
		FROM request_reservations rr
		JOIN worker_runs wr ON wr.id = rr.worker_run_id
		JOIN tasks t ON t.id = wr.task_id
		WHERE rr.reservation_id = ?
	`, auth.ReservationID).Scan(
		&workerID,
		&status,
		&storedHash,
		&leaseExpires,
		&engagementID,
		&reservationStatus,
		&reservationRunID,
		&reservationEngagementID,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidWorkerLease
		}
		return fmt.Errorf("verify request reservation: %w", err)
	}

	if workerID != auth.WorkerID ||
		reservationRunID != auth.RunID ||
		engagementID != auth.EngagementID ||
		reservationEngagementID != auth.EngagementID {
		return ErrInvalidWorkerLease
	}

	if subtle.ConstantTimeCompare(
		[]byte(storedHash), []byte(auth.TokenHash),
	) != 1 {
		return ErrInvalidWorkerLease
	}

	if reservationStatus != "reserved" {
		return errors.New("request reservation is no longer active")
	}

	if status != "claimed" && status != "running" {
		return ErrWorkerRunInactive
	}

	if !leaseExpires.Valid {
		return ErrWorkerLeaseExpired
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, leaseExpires.String)
	if err != nil {
		return fmt.Errorf("parse reserved worker lease expiration: %w", err)
	}
	if !now.Before(expiresAt) {
		return ErrWorkerLeaseExpired
	}

	return nil
}

// finishRequestReservation makes a reservation terminal exactly once.
// Budget consumption is deliberately never refunded.
func (s *Store) finishRequestReservation(
	ctx context.Context,
	auth *workerRequestAuthorization,
	failed bool,
) error {
	if auth == nil {
		return ErrInvalidWorkerLease
	}

	status := "completed"
	outcome := "completed"
	if failed {
		status = "failed"
		outcome = "failed"
	}

	nowText := time.Now().UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin request reservation completion: %w", err)
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `
		UPDATE request_reservations
		SET status = ?, finished_at = ?
		WHERE reservation_id = ?
		  AND worker_run_id = ?
		  AND engagement_id = ?
		  AND status = 'reserved'
	`, status, nowText, auth.ReservationID, auth.RunID, auth.EngagementID)
	if err != nil {
		return fmt.Errorf("finish request reservation: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check reservation completion: %w", err)
	}
	if changed != 1 {
		return errors.New("request reservation was missing or already finished")
	}

	var taskID string
	if err := tx.QueryRowContext(ctx, `
		SELECT task_id FROM worker_runs WHERE id = ?
	`, auth.RunID).Scan(&taskID); err != nil {
		return fmt.Errorf("load reservation worker task: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx,
		auth.EngagementID, taskID,
		"worker", auth.WorkerID,
		"worker.request_reservation_finished",
		"request_reservation", auth.ReservationID, outcome,
		map[string]any{
			"worker_run_id": auth.RunID,
			"finished_at":   nowText,
		},
	); err != nil {
		return fmt.Errorf("audit request reservation completion: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit request reservation completion: %w", err)
	}
	return nil
}

// HeartbeatWorker authenticates the worker and renews its lease.
// A cancellation-pending worker receives the cancellation signal without
// receiving an extended lease.
func (s *Store) HeartbeatWorker(
	ctx context.Context,
	workerID string,
	runID string,
	token string,
	leaseDuration time.Duration,
) (WorkerHeartbeatResult, error) {
	var result WorkerHeartbeatResult

	if err := validateWorkerLeaseInputs(workerID, runID, token); err != nil {
		return result, err
	}
	if err := validateLeaseDuration(leaseDuration); err != nil {
		return result, err
	}

	workerID = strings.TrimSpace(workerID)
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, fmt.Errorf("begin worker heartbeat: %w", err)
	}
	defer tx.Rollback()

	state, err := loadAuthenticatedWorkerRunTx(
		ctx, tx, workerID, runID, token, now,
	)
	if err != nil {
		return result, err
	}

	switch state.Status {
	case "cancel_requested":
		result.WorkerRunStatus = state.Status
		result.CancellationRequested = true
		result.LeaseExpiresAt = state.LeaseExpiresRaw

		if err := tx.Commit(); err != nil {
			return result, fmt.Errorf("commit cancellation response: %w", err)
		}
		return result, nil

	case "claimed", "running":
		// Continue below.

	default:
		return result, ErrWorkerRunInactive
	}

	newExpiry := timestamp(now.Add(leaseDuration))
	nowText := timestamp(now)

	update, err := tx.ExecContext(ctx, `
		UPDATE worker_runs
		SET status = 'running',
		    heartbeat_at = ?,
		    lease_expires_at = ?
		WHERE id = ?
		  AND worker_id = ?
		  AND lease_token_hash = ?
		  AND status IN ('claimed', 'running')
	`, nowText, newExpiry, runID, workerID, state.TokenHash)
	if err != nil {
		return result, fmt.Errorf("renew worker lease: %w", err)
	}

	changed, err := update.RowsAffected()
	if err != nil {
		return result, fmt.Errorf("check heartbeat update: %w", err)
	}
	if changed != 1 {
		return result, ErrWorkerRunInactive
	}

	if state.Status == "claimed" {
		if err := appendAuditTx(
			ctx, tx,
			state.EngagementID, state.TaskID,
			"worker", workerID,
			"worker.start",
			"worker_run", runID, "running",
			map[string]any{"lease_expires_at": newExpiry},
		); err != nil {
			return result, err
		}
	}

	if err := tx.Commit(); err != nil {
		return result, fmt.Errorf("commit worker heartbeat: %w", err)
	}

	result.WorkerRunStatus = "running"
	result.LeaseExpiresAt = newExpiry
	return result, nil
}

// RequestTaskCancellation signals the active worker without pretending
// that the worker has already stopped.
func (s *Store) RequestTaskCancellation(
	ctx context.Context,
	actor string,
	taskID string,
	reason string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("task ID", taskID); err != nil {
		return err
	}
	if err := requireText("cancellation reason", reason); err != nil {
		return err
	}

	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)

	if len(reason) > 1000 {
		return errors.New("cancellation reason cannot exceed 1000 bytes")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin worker cancellation request: %w", err)
	}
	defer tx.Rollback()

	var runID, workerID, engagementID string
	err = tx.QueryRowContext(ctx, `
		SELECT wr.id, wr.worker_id, t.engagement_id
		FROM worker_runs wr
		JOIN tasks t ON t.id = wr.task_id
		WHERE wr.task_id = ?
		  AND wr.status IN ('claimed', 'running')
	`, taskID).Scan(&runID, &workerID, &engagementID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrWorkerRunInactive
		}
		return fmt.Errorf("find active task worker: %w", err)
	}

	nowText := timestamp(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `
		UPDATE worker_runs
		SET status = 'cancel_requested',
		    cancel_requested_at = ?,
		    cancellation_reason = ?
		WHERE id = ?
		  AND status IN ('claimed', 'running')
	`, nowText, reason, runID)
	if err != nil {
		return fmt.Errorf("request worker cancellation: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check cancellation request: %w", err)
	}
	if changed != 1 {
		return ErrWorkerRunInactive
	}

	if err := appendAuditTx(
		ctx, tx,
		engagementID, taskID,
		"operator", actor,
		"worker.cancel_requested",
		"worker_run", runID, "requested",
		map[string]any{
			"worker_id": workerID,
			"reason":    reason,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit cancellation request: %w", err)
	}
	return nil
}

// AcknowledgeWorkerCancellation is the only normal worker transition that
// marks a cancellation-pending task as cancelled.
func (s *Store) AcknowledgeWorkerCancellation(
	ctx context.Context,
	workerID string,
	runID string,
	token string,
	workerMessage string,
) error {
	if err := validateWorkerLeaseInputs(workerID, runID, token); err != nil {
		return err
	}
	if len(workerMessage) > 1000 {
		return errors.New("worker cancellation message cannot exceed 1000 bytes")
	}

	workerID = strings.TrimSpace(workerID)
	workerMessage = strings.TrimSpace(workerMessage)
	now := time.Now().UTC()
	nowText := timestamp(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin cancellation acknowledgement: %w", err)
	}
	defer tx.Rollback()

	state, err := loadAuthenticatedWorkerRunTx(
		ctx, tx, workerID, runID, token, now,
	)
	if err != nil {
		return err
	}
	if state.Status != "cancel_requested" {
		return errors.New("worker run has no pending cancellation request")
	}

	update, err := tx.ExecContext(ctx, `
		UPDATE worker_runs
		SET status = 'cancelled',
		    cancel_acknowledged_at = ?,
		    finished_at = ?,
		    exit_code = 0
		WHERE id = ?
		  AND status = 'cancel_requested'
	`, nowText, nowText, runID)
	if err != nil {
		return fmt.Errorf("record worker cancellation acknowledgement: %w", err)
	}

	changed, err := update.RowsAffected()
	if err != nil {
		return fmt.Errorf("check cancellation acknowledgement: %w", err)
	}
	if changed != 1 {
		return ErrWorkerRunInactive
	}

	taskUpdate, err := tx.ExecContext(ctx, `
		UPDATE tasks
		SET status = 'cancelled',
		    updated_at = ?
		WHERE id = ?
		  AND status = 'running'
	`, nowText, state.TaskID)
	if err != nil {
		return fmt.Errorf("cancel task after worker acknowledgement: %w", err)
	}

	taskChanged, err := taskUpdate.RowsAffected()
	if err != nil {
		return fmt.Errorf("check cancelled task state: %w", err)
	}
	if taskChanged != 1 {
		return errors.New("task was not running when worker cancellation was acknowledged")
	}

	if err := appendAuditTx(
		ctx, tx,
		state.EngagementID, state.TaskID,
		"worker", workerID,
		"worker.cancel_acknowledged",
		"worker_run", runID, "cancelled",
		map[string]any{"worker_message": workerMessage},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit cancellation acknowledgement: %w", err)
	}
	return nil
}

// CompleteWorkerRun marks a normally finished worker run and task complete.
// It refuses completion while cancellation is pending or the kill switch is active.
func (s *Store) CompleteWorkerRun(
	ctx context.Context,
	workerID string,
	runID string,
	token string,
	summary string,
) error {
	if err := validateWorkerLeaseInputs(workerID, runID, token); err != nil {
		return err
	}
	if len(summary) > 2000 {
		return errors.New("completion summary cannot exceed 2000 bytes")
	}

	workerID = strings.TrimSpace(workerID)
	summary = strings.TrimSpace(summary)
	now := time.Now().UTC()
	nowText := timestamp(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin worker completion: %w", err)
	}
	defer tx.Rollback()

	state, err := loadAuthenticatedWorkerRunTx(
		ctx, tx, workerID, runID, token, now,
	)
	if err != nil {
		return err
	}
	if state.Status != "running" {
		if state.Status == "cancel_requested" {
			return ErrCancellationPending
		}
		return ErrWorkerRunInactive
	}

	var killSwitch int
	if err := tx.QueryRowContext(ctx, `
		SELECT kill_switch_active
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(&killSwitch); err != nil {
		return fmt.Errorf("check kill switch before completion: %w", err)
	}
	if killSwitch == 1 {
		return ErrCancellationPending
	}

	update, err := tx.ExecContext(ctx, `
		UPDATE worker_runs
		SET status = 'completed',
		    finished_at = ?,
		    lease_expires_at = NULL,
		    exit_code = 0
		WHERE id = ?
		  AND status = 'running'
	`, nowText, runID)
	if err != nil {
		return fmt.Errorf("complete worker run: %w", err)
	}

	changed, err := update.RowsAffected()
	if err != nil {
		return fmt.Errorf("check worker completion: %w", err)
	}
	if changed != 1 {
		return ErrWorkerRunInactive
	}

	taskUpdate, err := tx.ExecContext(ctx, `
		UPDATE tasks
		SET status = 'completed',
		    updated_at = ?
		WHERE id = ?
		  AND status = 'running'
	`, nowText, state.TaskID)
	if err != nil {
		return fmt.Errorf("complete task: %w", err)
	}

	taskChanged, err := taskUpdate.RowsAffected()
	if err != nil {
		return fmt.Errorf("check completed task: %w", err)
	}
	if taskChanged != 1 {
		return errors.New("task was not running when worker completion was recorded")
	}

	if err := appendAuditTx(
		ctx, tx,
		state.EngagementID, state.TaskID,
		"worker", workerID,
		"worker.complete",
		"worker_run", runID, "completed",
		map[string]any{"summary": summary},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit worker completion: %w", err)
	}
	return nil
}

// RecoverExpiredWorkerRuns moves abandoned work to paused/review-required.
// It never automatically requeues or restarts a task.
func (s *Store) RecoverExpiredWorkerRuns(
	ctx context.Context,
	actor string,
) (int, error) {
	if err := requireText("actor", actor); err != nil {
		return 0, err
	}
	actor = strings.TrimSpace(actor)

	now := time.Now().UTC()
	nowText := timestamp(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin expired worker recovery: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT
			wr.id,
			wr.task_id,
			t.engagement_id,
			wr.worker_id,
			wr.status,
			wr.lease_expires_at
		FROM worker_runs wr
		JOIN tasks t ON t.id = wr.task_id
		WHERE wr.status IN ('claimed', 'running', 'cancel_requested')
		  AND wr.lease_expires_at IS NOT NULL
		ORDER BY wr.lease_expires_at, wr.id
	`)
	if err != nil {
		return 0, fmt.Errorf("find worker leases for recovery: %w", err)
	}

	type expiredRun struct {
		runID      string
		taskID     string
		engagement string
		workerID   string
		status     string
		expires    time.Time
	}

	var expired []expiredRun
	for rows.Next() {
		var item expiredRun
		var expiresRaw string

		if err := rows.Scan(
			&item.runID,
			&item.taskID,
			&item.engagement,
			&item.workerID,
			&item.status,
			&expiresRaw,
		); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("read worker lease: %w", err)
		}

		item.expires, err = time.Parse(time.RFC3339Nano, expiresRaw)
		if err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("parse worker lease %s: %w", item.runID, err)
		}

		if !now.Before(item.expires) {
			expired = append(expired, item)
		}
	}

	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("iterate worker leases: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("close worker lease rows: %w", err)
	}

	recovered := 0

	for _, item := range expired {
		update, err := tx.ExecContext(ctx, `
			UPDATE worker_runs
			SET status = 'lease_expired',
			    finished_at = ?
			WHERE id = ?
			  AND status IN ('claimed', 'running', 'cancel_requested')
		`, nowText, item.runID)
		if err != nil {
			return recovered, fmt.Errorf("expire worker run %s: %w", item.runID, err)
		}

		changed, err := update.RowsAffected()
		if err != nil {
			return recovered, fmt.Errorf("check expired worker run: %w", err)
		}
		if changed != 1 {
			continue
		}

		taskUpdate, err := tx.ExecContext(ctx, `
			UPDATE tasks
			SET status = 'paused',
			    updated_at = ?
			WHERE id = ?
			  AND status = 'running'
		`, nowText, item.taskID)
		if err != nil {
			return recovered, fmt.Errorf("pause task after lease expiry: %w", err)
		}

		taskChanged, err := taskUpdate.RowsAffected()
		if err != nil {
			return recovered, fmt.Errorf("check paused task: %w", err)
		}
		if taskChanged != 1 {
			return recovered, fmt.Errorf(
				"task %s was not running during expired lease recovery",
				item.taskID,
			)
		}

		if err := appendAuditTx(
			ctx, tx,
			item.engagement, item.taskID,
			"operator", actor,
			"worker.lease_expired",
			"worker_run", item.runID, "review_required",
			map[string]any{
				"worker_id":       item.workerID,
				"previous_status": item.status,
				"task_status":     "paused",
				"automatic_retry": false,
			},
		); err != nil {
			return recovered, err
		}

		recovered++
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit expired worker recovery: %w", err)
	}
	return recovered, nil
}

// FailWorkerRun records an unexpected worker exit and pauses its task
// for operator review. It never automatically requeues the task.
func (s *Store) FailWorkerRun(
	ctx context.Context,
	workerID string,
	runID string,
	token string,
	exitCode int,
	reason string,
) error {
	if err := validateWorkerLeaseInputs(workerID, runID, token); err != nil {
		return err
	}
	if exitCode < 1 || exitCode > 255 {
		return errors.New("worker failure exit code must be between 1 and 255")
	}
	if err := requireText("worker failure reason", reason); err != nil {
		return err
	}
	if len(reason) > 1000 {
		return errors.New("worker failure reason cannot exceed 1000 bytes")
	}

	workerID = strings.TrimSpace(workerID)
	reason = strings.TrimSpace(reason)
	now := time.Now().UTC()
	nowText := timestamp(now)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin worker failure: %w", err)
	}
	defer tx.Rollback()

	state, err := loadAuthenticatedWorkerRunTx(
		ctx, tx, workerID, runID, token, now,
	)
	if err != nil {
		return err
	}
	if state.Status != "claimed" && state.Status != "running" {
		return ErrWorkerRunInactive
	}

	update, err := tx.ExecContext(ctx, `
        UPDATE worker_runs
        SET status = 'failed',
            finished_at = ?,
            lease_expires_at = NULL,
            exit_code = ?
        WHERE id = ?
          AND status IN ('claimed', 'running')
    `, nowText, exitCode, runID)
	if err != nil {
		return fmt.Errorf("mark worker failed: %w", err)
	}

	changed, err := update.RowsAffected()
	if err != nil {
		return fmt.Errorf("check worker failure update: %w", err)
	}
	if changed != 1 {
		return ErrWorkerRunInactive
	}

	taskUpdate, err := tx.ExecContext(ctx, `
        UPDATE tasks
        SET status = 'paused',
            updated_at = ?
        WHERE id = ?
          AND status = 'running'
    `, nowText, state.TaskID)
	if err != nil {
		return fmt.Errorf("pause task after worker failure: %w", err)
	}

	taskChanged, err := taskUpdate.RowsAffected()
	if err != nil {
		return fmt.Errorf("check paused task: %w", err)
	}
	if taskChanged != 1 {
		return errors.New("task was not running when worker failure was recorded")
	}

	if err := appendAuditTx(
		ctx, tx,
		state.EngagementID, state.TaskID,
		"supervisor", workerID,
		"worker.failed",
		"worker_run", runID, "review_required",
		map[string]any{
			"exit_code":       exitCode,
			"reason":          reason,
			"task_status":     "paused",
			"automatic_retry": false,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit worker failure: %w", err)
	}
	return nil
}

const maxGrantedBudget = 1024

// BudgetGrantStatus is the operator-visible view of a worker run's budget.
// It deliberately excludes the worker lease token.
type BudgetGrantStatus struct {
	RunID                string
	EngagementID         string
	GrantID              string
	GrantedBudget        int
	EffectiveLimit       int
	RequestsConsumed     int
	RemainingRequests    int
	GrantStatus          string
	EngagementCap        int
	CumulativeAllocation int
}

// GrantWorkerRunBudget atomically grants an operator-approved request budget
// to a claimed or running worker run. A run may be granted exactly once. The
// cumulative engagement allocation (all grants, including revoked and
// completed runs) must not exceed the engagement cap. The grant record, the
// effective worker-run limit and the audit event commit in one immediate
// writer transaction.
func (s *Store) GrantWorkerRunBudget(
	ctx context.Context,
	actor string,
	runID string,
	budget int,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("worker run ID", runID); err != nil {
		return err
	}
	actor = strings.TrimSpace(actor)

	if budget <= 0 {
		return ErrInvalidBudgetValue
	}
	if budget > maxGrantedBudget {
		return ErrBudgetValueTooLarge
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return fmt.Errorf("begin budget grant: %w", err)
	}
	defer tx.Rollback()

	var (
		engagementID  string
		status        string
		requestBudget int
		requestsUsed  int
		leaseExpires  sql.NullString
	)
	if err := tx.QueryRowContext(ctx, `
		SELECT
			t.engagement_id,
			wr.status,
			wr.request_budget,
			wr.requests_used,
			wr.lease_expires_at
		FROM worker_runs wr
		JOIN tasks t ON t.id = wr.task_id
		WHERE wr.id = ?
	`, runID).Scan(
		&engagementID,
		&status,
		&requestBudget,
		&requestsUsed,
		&leaseExpires,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("worker run %s not found: %w", runID, ErrWorkerRunInactive)
		}
		return fmt.Errorf("read worker run: %w", err)
	}

	if status != "claimed" && status != "running" {
		return fmt.Errorf(
			"worker run %s is not claimable; status is %q",
			runID, status,
		)
	}

	if requestBudget != 0 {
		return ErrBudgetGrantExists
	}

	if leaseExpires.Valid {
		expiresAt, err := time.Parse(time.RFC3339Nano, leaseExpires.String)
		if err != nil {
			return fmt.Errorf("parse worker lease expiration: %w", err)
		}
		if !time.Now().UTC().Before(expiresAt) {
			return ErrWorkerLeaseExpired
		}
	}

	now := time.Now().UTC()
	nowText := timestamp(now)

	var cumulative int
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(granted_budget), 0)
		FROM budget_grants
		WHERE engagement_id = ?
	`, engagementID).Scan(&cumulative); err != nil {
		return fmt.Errorf("read cumulative engagement allocation: %w", err)
	}

	var cap int
	if err := tx.QueryRowContext(ctx, `
		SELECT cap
		FROM engagement_request_budgets
		WHERE engagement_id = ?
	`, engagementID).Scan(&cap); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read engagement budget cap: %w", err)
	}

	if cumulative+budget > cap {
		return ErrBudgetExceedsCap
	}

	grantID, err := newID("bgt")
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO budget_grants (
			grant_id, engagement_id, worker_run_id,
			granted_budget, actor, granted_at, status
		) VALUES (?, ?, ?, ?, ?, ?, 'active')
	`,
		grantID, engagementID, runID, budget, actor, nowText,
	); err != nil {
		return fmt.Errorf("record budget grant: %w", err)
	}

	result, err := tx.ExecContext(ctx, `
		UPDATE worker_runs
		SET request_budget = ?
		WHERE id = ?
		  AND status IN ('claimed', 'running')
		  AND request_budget = 0
	`, budget, runID)
	if err != nil {
		return fmt.Errorf("apply budget grant to worker run: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check budget grant application: %w", err)
	}
	if changed != 1 {
		return ErrBudgetGrantExists
	}

	if err := appendAuditTx(
		ctx, tx,
		engagementID, "",
		"operator", actor,
		"worker.budget_grant",
		"worker_run", runID, "granted",
		map[string]any{
			"grant_id":          grantID,
			"granted_budget":    budget,
			"requests_consumed": requestsUsed,
			"engagement_cap":    cap,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit budget grant: %w", err)
	}
	return nil
}

// RevokeWorkerRunBudget atomically revokes the remaining budget of a worker
// run. The effective execution limit is reduced to requests_used, so no
// further reservations can pass while already-consumed budget is never
// refunded. The original grant record and revocation status are preserved.
func (s *Store) RevokeWorkerRunBudget(
	ctx context.Context,
	actor string,
	runID string,
	reason string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("worker run ID", runID); err != nil {
		return err
	}
	if err := requireText("revocation reason", reason); err != nil {
		return err
	}
	if len(reason) > 1000 {
		return errors.New("revocation reason cannot exceed 1000 bytes")
	}
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return fmt.Errorf("begin budget revocation: %w", err)
	}
	defer tx.Rollback()

	var (
		engagementID  string
		grantID       string
		grantedBudget int
		requestsUsed  int
		grantStatus   string
	)
	if err := tx.QueryRowContext(ctx, `
		SELECT
			bg.engagement_id,
			bg.grant_id,
			bg.granted_budget,
			bg.status,
			wr.requests_used
		FROM budget_grants bg
		JOIN worker_runs wr ON wr.id = bg.worker_run_id
		WHERE bg.worker_run_id = ?
	`, runID).Scan(
		&engagementID,
		&grantID,
		&grantedBudget,
		&grantStatus,
		&requestsUsed,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoActiveBudgetGrant
		}
		return fmt.Errorf("read budget grant: %w", err)
	}

	if grantStatus != "active" {
		return ErrNoActiveBudgetGrant
	}

	nowText := timestamp(time.Now().UTC())

	if _, err := tx.ExecContext(ctx, `
		UPDATE budget_grants
		SET status = 'revoked', revoked_at = ?
		WHERE worker_run_id = ? AND status = 'active'
	`, nowText, runID); err != nil {
		return fmt.Errorf("revoke budget grant: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE worker_runs
		SET request_budget = requests_used
		WHERE id = ?
	`, runID); err != nil {
		return fmt.Errorf("reduce effective budget limit: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx,
		engagementID, "",
		"operator", actor,
		"worker.budget_revoke",
		"worker_run", runID, "revoked",
		map[string]any{
			"grant_id":          grantID,
			"granted_budget":    grantedBudget,
			"requests_consumed": requestsUsed,
			"reason":            reason,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit budget revocation: %w", err)
	}
	return nil
}

// SetEngagementRequestBudgetCap sets the maximum cumulative number of requests
// ever granted to worker runs in an engagement. A new cap below the current
// cumulative allocation is rejected. A cap of zero permits no additional
// grants. Existing grants are never silently revoked.
func (s *Store) SetEngagementRequestBudgetCap(
	ctx context.Context,
	actor string,
	engagementID string,
	cap int,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("engagement ID", engagementID); err != nil {
		return err
	}
	if cap < 0 {
		return ErrNegativeBudgetCap
	}
	actor = strings.TrimSpace(actor)
	engagementID = strings.TrimSpace(engagementID)

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return fmt.Errorf("begin budget cap change: %w", err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM engagements
		WHERE id = ?
	`, engagementID).Scan(&exists); err != nil {
		return fmt.Errorf("read engagement: %w", err)
	}
	if exists == 0 {
		return fmt.Errorf("engagement %s not found", engagementID)
	}

	var cumulative int
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(granted_budget), 0)
		FROM budget_grants
		WHERE engagement_id = ?
	`, engagementID).Scan(&cumulative); err != nil {
		return fmt.Errorf("read cumulative engagement allocation: %w", err)
	}

	if cap < cumulative {
		return ErrBudgetCapBelowAllocation
	}

	nowText := timestamp(time.Now().UTC())

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO engagement_request_budgets (
			engagement_id, cap, updated_by, updated_at
		) VALUES (?, ?, ?, ?)
		ON CONFLICT(engagement_id)
		DO UPDATE SET
			cap = excluded.cap,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at
	`,
		engagementID, cap, actor, nowText,
	); err != nil {
		return fmt.Errorf("set engagement budget cap: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx,
		engagementID, "",
		"operator", actor,
		"engagement.request_budget_cap",
		"engagement", engagementID, "set",
		map[string]any{
			"cap":                   cap,
			"cumulative_allocation": cumulative,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit budget cap change: %w", err)
	}
	return nil
}

// GetWorkerRunBudgetStatus returns the operator-visible budget view of a
// worker run without exposing the worker lease token.
func (s *Store) GetWorkerRunBudgetStatus(
	ctx context.Context,
	runID string,
) (BudgetGrantStatus, error) {
	var result BudgetGrantStatus

	if err := requireText("worker run ID", runID); err != nil {
		return result, err
	}

	err := s.db.QueryRowContext(ctx, `
		SELECT
			wr.id,
			t.engagement_id,
			wr.request_budget,
			wr.requests_used
		FROM worker_runs wr
		JOIN tasks t ON t.id = wr.task_id
		WHERE wr.id = ?
	`, runID).Scan(
		&result.RunID,
		&result.EngagementID,
		&result.EffectiveLimit,
		&result.RequestsConsumed,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return result, fmt.Errorf("worker run %s not found: %w", runID, ErrWorkerRunInactive)
		}
		return result, fmt.Errorf("read worker run: %w", err)
	}

	result.RemainingRequests = result.EffectiveLimit - result.RequestsConsumed
	if result.RemainingRequests < 0 {
		result.RemainingRequests = 0
	}

	var grantID string
	var grantedBudget int
	var grantStatus string
	if err := s.db.QueryRowContext(ctx, `
		SELECT
			bg.grant_id,
			bg.granted_budget,
			bg.status
		FROM budget_grants bg
		WHERE bg.worker_run_id = ?
	`, runID).Scan(
		&grantID,
		&grantedBudget,
		&grantStatus,
	); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return result, fmt.Errorf("read budget grant: %w", err)
		}
		result.GrantStatus = "none"
	} else {
		result.GrantID = grantID
		result.GrantedBudget = grantedBudget
		result.GrantStatus = grantStatus
	}

	var cap int
	if err := s.db.QueryRowContext(ctx, `
		SELECT cap
		FROM engagement_request_budgets
		WHERE engagement_id = ?
	`, result.EngagementID).Scan(&cap); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return result, fmt.Errorf("read engagement budget cap: %w", err)
		}
		result.EngagementCap = 0
	} else {
		result.EngagementCap = cap
	}

	var cumulative int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(granted_budget), 0)
		FROM budget_grants
		WHERE engagement_id = ?
	`, result.EngagementID).Scan(&cumulative); err != nil {
		return result, fmt.Errorf("read cumulative engagement allocation: %w", err)
	}
	result.CumulativeAllocation = cumulative

	return result, nil
}
