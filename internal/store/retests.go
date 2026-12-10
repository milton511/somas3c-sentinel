package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type RetestRecord struct {
	ID           string `json:"id"`
	EngagementID string `json:"engagement_id"`
	FindingID    string `json:"finding_id"`
	TaskID       string `json:"task_id,omitempty"`
	Result       string `json:"result"`
	Notes        string `json:"notes"`
	TestedAt     string `json:"tested_at"`
	TestedBy     string `json:"tested_by"`
}

type RecordRetestInput struct {
	ActorID            string
	EngagementID       string
	FindingID          string
	TaskID             string
	Result             string
	Notes              string
	TestedBy           string
	FindingStatusAfter *FindingStatus
}

type RetestFilter struct {
	FindingID string
	Limit     int
	Offset    int
}

func (s *Store) RecordRetest(ctx context.Context, in RecordRetestInput) (string, error) {
	if err := requireText("actor ID", in.ActorID); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	if err := requireText("finding ID", in.FindingID); err != nil {
		return "", err
	}
	result := strings.ToLower(strings.TrimSpace(in.Result))
	switch result {
	case "pending", "reproduced", "not_reproduced", "inconclusive":
	default:
		return "", errors.New("retest result must be pending, reproduced, not_reproduced, or inconclusive")
	}
	notes, err := optionalBoundedText("retest notes", in.Notes, maxRetestNotes)
	if err != nil {
		return "", err
	}
	testedBy, err := requireBoundedText("tester", in.TestedBy, 128)
	if err != nil {
		return "", err
	}
	if in.FindingStatusAfter != nil {
		status, err := validateFindingStatus(*in.FindingStatusAfter)
		if err != nil {
			return "", err
		}
		if err := validateRetestResultStatus(result, status); err != nil {
			return "", err
		}
		in.FindingStatusAfter = &status
	}

	retestID, err := newID("retest")
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin retest transaction: %w", err)
	}
	defer tx.Rollback()

	var findingTaskID string
	err = tx.QueryRowContext(ctx, `
		SELECT f.task_id
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		WHERE f.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(in.FindingID), strings.TrimSpace(in.EngagementID)).Scan(&findingTaskID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("finding not found for this engagement")
	}
	if err != nil {
		return "", fmt.Errorf("read retest finding: %w", err)
	}

	retestTaskID := strings.TrimSpace(in.TaskID)
	if retestTaskID != "" {
		if _, err := loadTaskContextTx(ctx, tx, in.EngagementID, retestTaskID); err != nil {
			return "", err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO retests (
			id, finding_id, task_id, result, notes, tested_at, tested_by
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`,
		retestID, strings.TrimSpace(in.FindingID), nullIfEmpty(retestTaskID),
		result, notes, timestamp(now), testedBy,
	); err != nil {
		return "", fmt.Errorf("insert retest: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, strings.TrimSpace(in.EngagementID), findingTaskID, "operator", strings.TrimSpace(in.ActorID),
		"retest.record", "retest", retestID, result,
		map[string]any{
			"finding_id": strings.TrimSpace(in.FindingID),
			"task_id":    retestTaskID,
			"tested_by":  testedBy,
			"has_notes":  notes != "",
		},
	); err != nil {
		return "", err
	}

	if in.FindingStatusAfter != nil {
		if _, err := tx.ExecContext(ctx, `
			UPDATE findings SET status = ?, updated_at = ? WHERE id = ?
		`, string(*in.FindingStatusAfter), timestamp(now),
			strings.TrimSpace(in.FindingID)); err != nil {
			return "", fmt.Errorf("update finding after retest: %w", err)
		}
		if err := appendAuditTx(
			ctx, tx, strings.TrimSpace(in.EngagementID), findingTaskID, "operator", strings.TrimSpace(in.ActorID),
			"finding.status", "finding", strings.TrimSpace(in.FindingID),
			string(*in.FindingStatusAfter),
			map[string]any{
				"reason":    "retest",
				"retest_id": retestID,
			},
		); err != nil {
			return "", err
		}
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit retest: %w", err)
	}
	return retestID, nil
}

func validateRetestResultStatus(result string, status FindingStatus) error {
	switch result {
	case "pending", "inconclusive":
		if status != FindingRetestRequired {
			return errors.New("pending or inconclusive retests may only set retest_required")
		}
	case "reproduced":
		if status != FindingRetestRequired {
			return errors.New("reproduced retests may only set retest_required")
		}
	case "not_reproduced":
		if status != FindingFixed && status != FindingCandidate {
			return errors.New("not_reproduced retests may only set fixed or candidate")
		}
	}
	return nil
}

func (s *Store) ListRetests(
	ctx context.Context,
	engagementID string,
	filter RetestFilter,
) ([]RetestRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}
	limit, offset := normalizeLimit(filter.Limit, filter.Offset)

	var query strings.Builder
	query.WriteString(`
		SELECT r.id, t.engagement_id, r.finding_id, r.task_id, r.result,
		       r.notes, r.tested_at, r.tested_by
		FROM retests r
		JOIN findings f ON f.id = r.finding_id
		JOIN tasks t ON t.id = f.task_id
		WHERE t.engagement_id = ?
	`)
	args := []any{strings.TrimSpace(engagementID)}
	if findingID := strings.TrimSpace(filter.FindingID); findingID != "" {
		query.WriteString(" AND r.finding_id = ?")
		args = append(args, findingID)
	}
	query.WriteString(" ORDER BY r.tested_at, r.id LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list retests: %w", err)
	}
	defer rows.Close()

	var records []RetestRecord
	for rows.Next() {
		var record RetestRecord
		var taskID sql.NullString
		if err := rows.Scan(
			&record.ID, &record.EngagementID, &record.FindingID, &taskID,
			&record.Result, &record.Notes, &record.TestedAt, &record.TestedBy,
		); err != nil {
			return nil, fmt.Errorf("scan retest: %w", err)
		}
		record.TaskID = taskID.String
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate retests: %w", err)
	}
	return records, nil
}
