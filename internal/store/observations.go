package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ObservationRecord struct {
	ID               string  `json:"id"`
	EngagementID     string  `json:"engagement_id"`
	TaskID           string  `json:"task_id"`
	AssetID          string  `json:"asset_id,omitempty"`
	ToolInvocationID string  `json:"tool_invocation_id,omitempty"`
	Source           string  `json:"source"`
	ObservationType  string  `json:"observation_type"`
	Value            string  `json:"value"`
	Confidence       float64 `json:"confidence"`
	ObservedAt       string  `json:"observed_at"`
}

type CreateObservationInput struct {
	ActorID          string
	EngagementID     string
	TaskID           string
	AssetID          string
	ToolInvocationID string
	Source           string
	ObservationType  string
	Value            string
	Confidence       float64
}

type ObservationFilter struct {
	TaskID          string
	AssetID         string
	Source          string
	ObservationType string
	Limit           int
	Offset          int
}

func (s *Store) CreateObservation(ctx context.Context, in CreateObservationInput) (string, error) {
	if err := requireText("actor ID", in.ActorID); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	if err := requireText("task ID", in.TaskID); err != nil {
		return "", err
	}
	source, err := requireBoundedText("observation source", in.Source, 128)
	if err != nil {
		return "", err
	}
	observationType, err := requireBoundedText("observation type", in.ObservationType, 128)
	if err != nil {
		return "", err
	}
	value, err := validateObservationValue(in.Value)
	if err != nil {
		return "", err
	}
	if err := validateConfidence(in.Confidence); err != nil {
		return "", err
	}

	observationID, err := newID("observation")
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin observation transaction: %w", err)
	}
	defer tx.Rollback()

	task, err := loadTaskContextTx(ctx, tx, in.EngagementID, in.TaskID)
	if err != nil {
		return "", err
	}
	assetID := strings.TrimSpace(in.AssetID)
	if err := requireTaskAssetApprovedTx(ctx, tx, task, assetID); err != nil {
		return "", err
	}

	toolInvocationID := strings.TrimSpace(in.ToolInvocationID)
	if toolInvocationID != "" {
		var invocationTaskID string
		err := tx.QueryRowContext(ctx, `
			SELECT task_id FROM tool_invocations WHERE id = ?
		`, toolInvocationID).Scan(&invocationTaskID)
		if errors.Is(err, sql.ErrNoRows) {
			return "", errors.New("tool invocation not found")
		}
		if err != nil {
			return "", fmt.Errorf("read observation tool invocation: %w", err)
		}
		if invocationTaskID != task.ID {
			return "", errors.New("tool invocation belongs to a different task")
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO observations (
			id, task_id, asset_id, tool_invocation_id, source,
			observation_type, value, confidence, observed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		observationID, task.ID, nullIfEmpty(assetID),
		nullIfEmpty(toolInvocationID), source, observationType,
		value, in.Confidence, timestamp(now),
	); err != nil {
		return "", fmt.Errorf("insert observation: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, task.EngagementID, task.ID, "operator", strings.TrimSpace(in.ActorID),
		"observation.create", "observation", observationID, "created",
		map[string]any{
			"asset_id":           assetID,
			"tool_invocation_id": toolInvocationID,
			"source":             source,
			"observation_type":   observationType,
			"confidence":         in.Confidence,
		},
	); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit observation: %w", err)
	}
	return observationID, nil
}

func (s *Store) ListObservations(
	ctx context.Context,
	engagementID string,
	filter ObservationFilter,
) ([]ObservationRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}
	limit, offset := normalizeLimit(filter.Limit, filter.Offset)

	var query strings.Builder
	query.WriteString(`
		SELECT o.id, t.engagement_id, o.task_id, o.asset_id,
		       o.tool_invocation_id, o.source, o.observation_type,
		       o.value, o.confidence, o.observed_at
		FROM observations o
		JOIN tasks t ON t.id = o.task_id
		WHERE t.engagement_id = ?
	`)
	args := []any{strings.TrimSpace(engagementID)}
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		query.WriteString(" AND o.task_id = ?")
		args = append(args, taskID)
	}
	if assetID := strings.TrimSpace(filter.AssetID); assetID != "" {
		query.WriteString(" AND o.asset_id = ?")
		args = append(args, assetID)
	}
	if source := strings.TrimSpace(filter.Source); source != "" {
		query.WriteString(" AND o.source = ?")
		args = append(args, source)
	}
	if observationType := strings.TrimSpace(filter.ObservationType); observationType != "" {
		query.WriteString(" AND o.observation_type = ?")
		args = append(args, observationType)
	}
	query.WriteString(" ORDER BY o.observed_at, o.id LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list observations: %w", err)
	}
	defer rows.Close()

	var records []ObservationRecord
	for rows.Next() {
		var record ObservationRecord
		var assetID, toolInvocationID sql.NullString
		if err := rows.Scan(
			&record.ID, &record.EngagementID, &record.TaskID, &assetID,
			&toolInvocationID, &record.Source, &record.ObservationType,
			&record.Value, &record.Confidence, &record.ObservedAt,
		); err != nil {
			return nil, fmt.Errorf("scan observation: %w", err)
		}
		record.AssetID = assetID.String
		record.ToolInvocationID = toolInvocationID.String
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate observations: %w", err)
	}
	return records, nil
}
