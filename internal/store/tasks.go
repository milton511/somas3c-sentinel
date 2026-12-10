package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type TaskInput struct {
	EngagementID    string
	AuthorizationID string
	Title           string
	Phase           string
	Priority        int
	ScopeAssetIDs   []string
}

type TaskRecord struct {
	ID              string
	EngagementID    string
	AuthorizationID string
	Title           string
	Phase           string
	Status          string
	Priority        int
	CreatedAt       string
	UpdatedAt       string
	ScopeAssetIDs   []string
}

func normalizeTaskScopeIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, errors.New("at least one approved scope asset is required")
	}
	if len(ids) > 128 {
		return nil, errors.New("a task cannot contain more than 128 scope assets")
	}

	seen := make(map[string]struct{}, len(ids))
	result := make([]string, 0, len(ids))

	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, errors.New("scope asset IDs cannot be empty")
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("duplicate scope asset ID: %s", id)
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}

	sort.Strings(result)
	return result, nil
}

func validateTaskPhase(phase string) (string, error) {
	phase = strings.TrimSpace(strings.ToLower(phase))

	switch phase {
	case "recon",
		"enumeration",
		"vulnerability_assessment",
		"validation",
		"cleanup",
		"reporting",
		"retest":
		return phase, nil

	case "post_exploitation":
		return "", errors.New(
			"post_exploitation tasks are disabled pending a separate approval and execution-control model",
		)

	default:
		return "", fmt.Errorf("unsupported task phase: %s", phase)
	}
}

// validateTaskAuthorizationTx checks that the selected authorization belongs
// to the engagement and is approved and active at the time of the check.
func validateTaskAuthorizationTx(
	ctx context.Context,
	tx *sql.Tx,
	engagementID string,
	authorizationID string,
	now time.Time,
) error {
	var engagementStatus string
	if err := tx.QueryRowContext(ctx,
		"SELECT status FROM engagements WHERE id = ?",
		engagementID,
	).Scan(&engagementStatus); err != nil {
		return fmt.Errorf("engagement not found: %w", err)
	}

	if engagementStatus != "active" {
		return fmt.Errorf(
			"engagement must be active; current status is %s",
			engagementStatus,
		)
	}

	var authStatus, startsAtRaw, expiresAtRaw string
	err := tx.QueryRowContext(ctx, `
		SELECT status, starts_at, expires_at
		FROM authorizations
		WHERE id = ? AND engagement_id = ?
	`, authorizationID, engagementID).Scan(
		&authStatus,
		&startsAtRaw,
		&expiresAtRaw,
	)
	if err != nil {
		return fmt.Errorf(
			"authorization not found for this engagement: %w",
			err,
		)
	}

	if authStatus != "approved" {
		return fmt.Errorf(
			"authorization must be approved; current status is %s",
			authStatus,
		)
	}

	startsAt, err := time.Parse(time.RFC3339Nano, startsAtRaw)
	if err != nil {
		return fmt.Errorf("invalid authorization start timestamp: %w", err)
	}

	expiresAt, err := time.Parse(time.RFC3339Nano, expiresAtRaw)
	if err != nil {
		return fmt.Errorf("invalid authorization expiry timestamp: %w", err)
	}

	if now.Before(startsAt) {
		return errors.New("authorization is not active yet")
	}
	if !now.Before(expiresAt) {
		return errors.New("authorization has expired")
	}

	return nil
}

func (s *Store) CreateTask(
	ctx context.Context,
	actor string,
	in TaskInput,
) (string, error) {
	if err := requireText("actor", actor); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	if err := requireText("authorization ID", in.AuthorizationID); err != nil {
		return "", err
	}
	if err := requireText("task title", in.Title); err != nil {
		return "", err
	}

	in.Title = strings.TrimSpace(in.Title)
	if len(in.Title) > 160 {
		return "", errors.New("task title cannot exceed 160 bytes")
	}

	phase, err := validateTaskPhase(in.Phase)
	if err != nil {
		return "", err
	}

	if in.Priority < 0 || in.Priority > 100 {
		return "", errors.New("task priority must be between 0 and 100")
	}

	scopeIDs, err := normalizeTaskScopeIDs(in.ScopeAssetIDs)
	if err != nil {
		return "", err
	}

	taskID, err := newID("task")
	if err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin task creation: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	nowText := timestamp(now)

	if err := validateTaskAuthorizationTx(
		ctx, tx, in.EngagementID, in.AuthorizationID, now,
	); err != nil {
		return "", err
	}

	// Every task must be explicitly linked to approved scope assets
	// belonging to the same engagement.
	for _, scopeID := range scopeIDs {
		var scopeEngagementID, scopeStatus string

		err := tx.QueryRowContext(ctx, `
			SELECT engagement_id, status
			FROM scope_assets
			WHERE id = ?
		`, scopeID).Scan(&scopeEngagementID, &scopeStatus)
		if err != nil {
			return "", fmt.Errorf("scope asset %s not found: %w", scopeID, err)
		}

		if scopeEngagementID != in.EngagementID {
			return "", fmt.Errorf(
				"scope asset %s belongs to a different engagement",
				scopeID,
			)
		}
		if scopeStatus != "approved" {
			return "", fmt.Errorf(
				"scope asset %s must be approved; current status is %s",
				scopeID,
				scopeStatus,
			)
		}
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO tasks (
			id, engagement_id, authorization_id,
			title, phase, status, priority,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, 'draft', ?, ?, ?)
	`,
		taskID,
		in.EngagementID,
		in.AuthorizationID,
		in.Title,
		phase,
		in.Priority,
		nowText,
		nowText,
	)
	if err != nil {
		return "", fmt.Errorf("create task: %w", err)
	}

	for _, scopeID := range scopeIDs {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO task_scope_assets (task_id, scope_asset_id, added_at)
			VALUES (?, ?, ?)
		`, taskID, scopeID, nowText)
		if err != nil {
			return "", fmt.Errorf("assign scope asset %s: %w", scopeID, err)
		}
	}

	if err := appendAuditTx(
		ctx,
		tx,
		in.EngagementID,
		taskID,
		"operator",
		actor,
		"task.create",
		"task",
		taskID,
		"draft",
		map[string]any{
			"authorization_id": in.AuthorizationID,
			"title":            in.Title,
			"phase":            phase,
			"priority":         in.Priority,
			"scope_asset_ids":  scopeIDs,
		},
	); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit task creation: %w", err)
	}

	return taskID, nil
}

// QueueTask revalidates authorization and scope immediately before queueing.
// Queueing does not start a worker or generate network traffic.
func (s *Store) QueueTask(
	ctx context.Context,
	actor string,
	taskID string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("task ID", taskID); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin task queue operation: %w", err)
	}
	defer tx.Rollback()

	var engagementID, authorizationID, phase, status string
	err = tx.QueryRowContext(ctx, `
		SELECT engagement_id, authorization_id, phase, status
		FROM tasks
		WHERE id = ?
	`, taskID).Scan(
		&engagementID,
		&authorizationID,
		&phase,
		&status,
	)
	if err != nil {
		return fmt.Errorf("task not found: %w", err)
	}

	if status != "draft" {
		return fmt.Errorf(
			"only draft tasks can be queued; current status is %s",
			status,
		)
	}

	// Defense in depth: never queue a phase that is not enabled.
	if phase == "post_exploitation" {
		return errors.New("post_exploitation tasks cannot be queued")
	}

	now := time.Now().UTC()
	if err := validateTaskAuthorizationTx(
		ctx, tx, engagementID, authorizationID, now,
	); err != nil {
		return fmt.Errorf("task authority check failed: %w", err)
	}

	var totalScopes, approvedScopes int
	err = tx.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(
				CASE
					WHEN sa.engagement_id = ? AND sa.status = 'approved'
					THEN 1 ELSE 0
				END
			), 0)
		FROM task_scope_assets tsa
		JOIN scope_assets sa ON sa.id = tsa.scope_asset_id
		WHERE tsa.task_id = ?
	`, engagementID, taskID).Scan(&totalScopes, &approvedScopes)
	if err != nil {
		return fmt.Errorf("revalidate task scope: %w", err)
	}

	if totalScopes == 0 {
		return errors.New("task has no assigned scope assets")
	}
	if approvedScopes != totalScopes {
		return errors.New(
			"one or more assigned scope assets are no longer approved for this engagement",
		)
	}

	nowText := timestamp(now)
	result, err := tx.ExecContext(ctx, `
		UPDATE tasks
		SET status = 'queued', updated_at = ?
		WHERE id = ? AND status = 'draft'
	`, nowText, taskID)
	if err != nil {
		return fmt.Errorf("queue task: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check task queue result: %w", err)
	}
	if changed != 1 {
		return errors.New("task state changed unexpectedly; queue operation rejected")
	}

	if err := appendAuditTx(
		ctx,
		tx,
		engagementID,
		taskID,
		"operator",
		actor,
		"task.queue",
		"task",
		taskID,
		"queued",
		map[string]any{
			"authorization_id":  authorizationID,
			"scope_asset_count": totalScopes,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit task queue operation: %w", err)
	}

	return nil
}

func (s *Store) GetTask(
	ctx context.Context,
	taskID string,
) (TaskRecord, error) {
	var task TaskRecord

	if err := requireText("task ID", taskID); err != nil {
		return task, err
	}

	err := s.db.QueryRowContext(ctx, `
		SELECT
			id, engagement_id, authorization_id,
			title, phase, status, priority,
			created_at, updated_at
		FROM tasks
		WHERE id = ?
	`, taskID).Scan(
		&task.ID,
		&task.EngagementID,
		&task.AuthorizationID,
		&task.Title,
		&task.Phase,
		&task.Status,
		&task.Priority,
		&task.CreatedAt,
		&task.UpdatedAt,
	)
	if err != nil {
		return task, fmt.Errorf("task not found: %w", err)
	}

	task.ScopeAssetIDs = make([]string, 0)

	rows, err := s.db.QueryContext(ctx, `
		SELECT scope_asset_id
		FROM task_scope_assets
		WHERE task_id = ?
		ORDER BY scope_asset_id
	`, taskID)
	if err != nil {
		return task, fmt.Errorf("read task scope assignments: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var scopeID string
		if err := rows.Scan(&scopeID); err != nil {
			return task, fmt.Errorf("read task scope assignment: %w", err)
		}
		task.ScopeAssetIDs = append(task.ScopeAssetIDs, scopeID)
	}

	if err := rows.Err(); err != nil {
		return task, fmt.Errorf("iterate task scope assignments: %w", err)
	}

	return task, nil
}

// CancelTask cancels work that has not started. Running tasks require the
// worker cancellation protocol and therefore cannot use this transition.
func (s *Store) CancelTask(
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin task cancellation: %w", err)
	}
	defer tx.Rollback()

	var engagementID, status string
	if err := tx.QueryRowContext(ctx, `
		SELECT engagement_id, status FROM tasks WHERE id = ?
	`, taskID).Scan(&engagementID, &status); err != nil {
		return fmt.Errorf("task not found: %w", err)
	}

	if status != "draft" && status != "queued" {
		return fmt.Errorf(
			"only draft or queued tasks can be cancelled without a worker handshake; current status is %s",
			status,
		)
	}

	now := timestamp(time.Now().UTC())
	result, err := tx.ExecContext(ctx, `
		UPDATE tasks
		SET status = 'cancelled', updated_at = ?
		WHERE id = ? AND status IN ('draft', 'queued')
	`, now, taskID)
	if err != nil {
		return fmt.Errorf("cancel task: %w", err)
	}

	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check task cancellation result: %w", err)
	}
	if changed != 1 {
		return errors.New("task state changed unexpectedly; cancellation rejected")
	}

	if err := appendAuditTx(
		ctx, tx, engagementID, taskID,
		"operator", actor,
		"task.cancel", "task", taskID, "cancelled",
		map[string]any{"reason": strings.TrimSpace(reason)},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit task cancellation: %w", err)
	}
	return nil
}
