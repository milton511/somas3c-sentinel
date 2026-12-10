package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ToolInvocationRecord struct {
	ID              string          `json:"id"`
	EngagementID    string          `json:"engagement_id"`
	TaskID          string          `json:"task_id"`
	WorkerRunID     string          `json:"worker_run_id,omitempty"`
	Adapter         string          `json:"adapter"`
	ToolName        string          `json:"tool_name"`
	ToolVersion     string          `json:"tool_version,omitempty"`
	ActionClass     string          `json:"action_class"`
	Target          string          `json:"target,omitempty"`
	PolicyDecision  string          `json:"policy_decision"`
	ApprovalID      string          `json:"approval_id,omitempty"`
	ExecutionStatus string          `json:"execution_status"`
	ArgumentsJSON   json.RawMessage `json:"arguments_json"`
	ExitCode        *int            `json:"exit_code,omitempty"`
	ResultSummary   string          `json:"result_summary,omitempty"`
	ErrorSummary    string          `json:"error_summary,omitempty"`
	StartedAt       string          `json:"started_at"`
	FinishedAt      string          `json:"finished_at,omitempty"`
}

type StartToolInvocationInput struct {
	ActorID        string
	EngagementID   string
	TaskID         string
	WorkerRunID    string
	Adapter        string
	ToolName       string
	ToolVersion    string
	ActionClass    string
	Target         string
	PolicyDecision string
	ApprovalID     string
	ArgumentsJSON  json.RawMessage
}

type FinishToolInvocationInput struct {
	ActorID         string
	EngagementID    string
	InvocationID    string
	ExecutionStatus string
	ExitCode        *int
	ResultSummary   string
	ErrorSummary    string
}

type ToolInvocationFilter struct {
	TaskID          string
	ExecutionStatus string
	Limit           int
	Offset          int
}

func (s *Store) StartToolInvocation(
	ctx context.Context,
	in StartToolInvocationInput,
) (string, error) {
	if err := requireText("actor ID", in.ActorID); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	if err := requireText("task ID", in.TaskID); err != nil {
		return "", err
	}
	adapter, err := requireBoundedText("adapter", in.Adapter, 128)
	if err != nil {
		return "", err
	}
	toolName, err := requireBoundedText("tool name", in.ToolName, 128)
	if err != nil {
		return "", err
	}
	toolVersion, err := optionalBoundedText("tool version", in.ToolVersion, 64)
	if err != nil {
		return "", err
	}
	actionClass, err := requireBoundedText("action class", in.ActionClass, 64)
	if err != nil {
		return "", err
	}
	target, err := sanitizeOptionalBoundedText("target", in.Target, 2048)
	if err != nil {
		return "", err
	}
	policyDecision := strings.ToLower(strings.TrimSpace(in.PolicyDecision))
	switch policyDecision {
	case "allow", "deny", "approval_pending", "error":
	default:
		return "", errors.New("policy decision must be allow, deny, approval_pending, or error")
	}
	approvalID, err := optionalBoundedText("approval ID", in.ApprovalID, 128)
	if err != nil {
		return "", err
	}
	arguments, err := sanitizeJSONObject("tool arguments", in.ArgumentsJSON, maxInvocationArgs)
	if err != nil {
		return "", err
	}

	invocationID, err := newID("invocation")
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin tool invocation transaction: %w", err)
	}
	defer tx.Rollback()

	task, err := loadTaskContextTx(ctx, tx, in.EngagementID, in.TaskID)
	if err != nil {
		return "", err
	}

	workerRunID := strings.TrimSpace(in.WorkerRunID)
	if workerRunID != "" {
		var runTaskID string
		err := tx.QueryRowContext(ctx, `
			SELECT task_id FROM worker_runs WHERE id = ?
		`, workerRunID).Scan(&runTaskID)
		if errors.Is(err, sql.ErrNoRows) {
			return "", errors.New("worker run not found")
		}
		if err != nil {
			return "", fmt.Errorf("read worker run: %w", err)
		}
		if runTaskID != task.ID {
			return "", errors.New("worker run belongs to a different task")
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO tool_invocations (
			id, task_id, worker_run_id, tool_name, tool_version, adapter,
			action_class, target, policy_decision, approval_id,
			execution_status, arguments_json, started_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'started', ?, ?)
	`,
		invocationID, task.ID, nullIfEmpty(workerRunID), toolName,
		nullIfEmpty(toolVersion), adapter, actionClass, nullIfEmpty(target),
		policyDecision, nullIfEmpty(approvalID), string(arguments), timestamp(now),
	); err != nil {
		return "", fmt.Errorf("insert tool invocation: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, task.EngagementID, task.ID, "worker", strings.TrimSpace(in.ActorID),
		"tool.start", "tool_invocation", invocationID, "started",
		map[string]any{
			"tool_name":        toolName,
			"tool_version":     toolVersion,
			"adapter":          adapter,
			"action_class":     actionClass,
			"policy_decision":  policyDecision,
			"worker_run_id":    workerRunID,
			"has_target":       target != "",
			"arguments_sha256": argumentsDigest(arguments),
		},
	); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit tool invocation: %w", err)
	}
	return invocationID, nil
}

func (s *Store) FinishToolInvocation(
	ctx context.Context,
	in FinishToolInvocationInput,
) error {
	if err := requireText("actor ID", in.ActorID); err != nil {
		return err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return err
	}
	if err := requireText("invocation ID", in.InvocationID); err != nil {
		return err
	}
	status := strings.ToLower(strings.TrimSpace(in.ExecutionStatus))
	switch status {
	case "succeeded", "failed", "cancelled", "denied":
	default:
		return errors.New("execution status must be succeeded, failed, cancelled, or denied")
	}
	if in.ExitCode != nil && (*in.ExitCode < 0 || *in.ExitCode > 255) {
		return errors.New("exit code must be between 0 and 255")
	}
	resultSummary, err := sanitizeOptionalBoundedText("result summary", in.ResultSummary, maxInvocationSummary)
	if err != nil {
		return err
	}
	errorSummary, err := sanitizeOptionalBoundedText("error summary", in.ErrorSummary, maxInvocationError)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tool finish transaction: %w", err)
	}
	defer tx.Rollback()

	var taskID, currentStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT ti.task_id, ti.execution_status
		FROM tool_invocations ti
		JOIN tasks t ON t.id = ti.task_id
		WHERE ti.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(in.InvocationID), strings.TrimSpace(in.EngagementID)).Scan(
		&taskID, &currentStatus,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("tool invocation not found for this engagement")
	}
	if err != nil {
		return fmt.Errorf("read tool invocation: %w", err)
	}
	if currentStatus != "started" {
		return errors.New("tool invocation has already finished")
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE tool_invocations
		SET execution_status = ?, exit_code = ?, result_summary = ?,
		    error_summary = ?, finished_at = ?
		WHERE id = ?
	`, status, in.ExitCode, nullIfEmpty(resultSummary),
		errorSummary, timestamp(now), strings.TrimSpace(in.InvocationID)); err != nil {
		return fmt.Errorf("finish tool invocation: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, strings.TrimSpace(in.EngagementID), taskID, "worker", strings.TrimSpace(in.ActorID),
		"tool.finish", "tool_invocation", strings.TrimSpace(in.InvocationID), status,
		map[string]any{
			"exit_code":          in.ExitCode,
			"has_result_summary": resultSummary != "",
			"has_error_summary":  errorSummary != "",
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tool finish: %w", err)
	}
	return nil
}

func (s *Store) GetToolInvocation(
	ctx context.Context,
	engagementID, invocationID string,
) (ToolInvocationRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return ToolInvocationRecord{}, err
	}
	if err := requireText("invocation ID", invocationID); err != nil {
		return ToolInvocationRecord{}, err
	}

	var record ToolInvocationRecord
	var workerRunID, toolVersion, target, approvalID sql.NullString
	var exitCode sql.NullInt64
	var arguments, resultSummary, errorSummary, finishedAt sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT ti.id, t.engagement_id, ti.task_id, ti.worker_run_id, ti.adapter,
		       ti.tool_name, ti.tool_version, ti.action_class, ti.target,
		       ti.policy_decision, ti.approval_id, ti.execution_status,
		       ti.arguments_json, ti.exit_code, ti.result_summary,
		       ti.error_summary, ti.started_at, ti.finished_at
		FROM tool_invocations ti
		JOIN tasks t ON t.id = ti.task_id
		WHERE ti.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(invocationID), strings.TrimSpace(engagementID)).Scan(
		&record.ID, &record.EngagementID, &record.TaskID, &workerRunID,
		&record.Adapter, &record.ToolName, &toolVersion, &record.ActionClass,
		&target, &record.PolicyDecision, &approvalID, &record.ExecutionStatus,
		&arguments, &exitCode, &resultSummary, &errorSummary,
		&record.StartedAt, &finishedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ToolInvocationRecord{}, errors.New("tool invocation not found for this engagement")
	}
	if err != nil {
		return ToolInvocationRecord{}, fmt.Errorf("read tool invocation: %w", err)
	}
	record.WorkerRunID = workerRunID.String
	record.ToolVersion = toolVersion.String
	record.Target = sanitizeSensitiveString(target.String)
	record.ApprovalID = approvalID.String
	record.ArgumentsJSON, err = sanitizeStoredJSONObject(
		"tool arguments", json.RawMessage(arguments.String),
	)
	if err != nil {
		return ToolInvocationRecord{}, err
	}
	record.ResultSummary = sanitizeSensitiveString(resultSummary.String)
	record.ErrorSummary = sanitizeSensitiveString(errorSummary.String)
	record.FinishedAt = finishedAt.String
	if exitCode.Valid {
		value := int(exitCode.Int64)
		record.ExitCode = &value
	}
	return record, nil
}

func (s *Store) ListToolInvocations(
	ctx context.Context,
	engagementID string,
	filter ToolInvocationFilter,
) ([]ToolInvocationRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}
	if filter.ExecutionStatus != "" {
		switch filter.ExecutionStatus {
		case "started", "succeeded", "failed", "cancelled", "denied", "unknown":
		default:
			return nil, errors.New("invalid execution status")
		}
	}
	limit, offset := normalizeLimit(filter.Limit, filter.Offset)

	var query strings.Builder
	query.WriteString(`
		SELECT ti.id, t.engagement_id, ti.task_id, ti.worker_run_id, ti.adapter,
		       ti.tool_name, ti.tool_version, ti.action_class, ti.target,
		       ti.policy_decision, ti.approval_id, ti.execution_status,
		       ti.arguments_json, ti.exit_code, ti.result_summary,
		       ti.error_summary, ti.started_at, ti.finished_at
		FROM tool_invocations ti
		JOIN tasks t ON t.id = ti.task_id
		WHERE t.engagement_id = ?
	`)
	args := []any{strings.TrimSpace(engagementID)}
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		query.WriteString(" AND ti.task_id = ?")
		args = append(args, taskID)
	}
	if filter.ExecutionStatus != "" {
		query.WriteString(" AND ti.execution_status = ?")
		args = append(args, filter.ExecutionStatus)
	}
	query.WriteString(" ORDER BY ti.started_at DESC, ti.id LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list tool invocations: %w", err)
	}
	defer rows.Close()

	var records []ToolInvocationRecord
	for rows.Next() {
		var record ToolInvocationRecord
		var workerRunID, toolVersion, target, approvalID sql.NullString
		var exitCode sql.NullInt64
		var arguments, resultSummary, errorSummary, finishedAt sql.NullString
		if err := rows.Scan(
			&record.ID, &record.EngagementID, &record.TaskID, &workerRunID,
			&record.Adapter, &record.ToolName, &toolVersion, &record.ActionClass,
			&target, &record.PolicyDecision, &approvalID, &record.ExecutionStatus,
			&arguments, &exitCode, &resultSummary, &errorSummary,
			&record.StartedAt, &finishedAt,
		); err != nil {
			return nil, fmt.Errorf("scan tool invocation: %w", err)
		}
		record.WorkerRunID = workerRunID.String
		record.ToolVersion = toolVersion.String
		record.Target = sanitizeSensitiveString(target.String)
		record.ApprovalID = approvalID.String
		record.ArgumentsJSON, err = sanitizeStoredJSONObject(
			"tool arguments", json.RawMessage(arguments.String),
		)
		if err != nil {
			return nil, err
		}
		record.ResultSummary = sanitizeSensitiveString(resultSummary.String)
		record.ErrorSummary = sanitizeSensitiveString(errorSummary.String)
		record.FinishedAt = finishedAt.String
		if exitCode.Valid {
			value := int(exitCode.Int64)
			record.ExitCode = &value
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate tool invocations: %w", err)
	}
	return records, nil
}

func argumentsDigest(arguments json.RawMessage) string {
	sum := sha256.Sum256(arguments)
	return hex.EncodeToString(sum[:])
}
