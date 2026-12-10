package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type HypothesisStatus string

const (
	HypothesisProposed  HypothesisStatus = "proposed"
	HypothesisApproved  HypothesisStatus = "approved"
	HypothesisTesting   HypothesisStatus = "testing"
	HypothesisConfirmed HypothesisStatus = "confirmed"
	HypothesisRejected  HypothesisStatus = "rejected"
	HypothesisBlocked   HypothesisStatus = "blocked"
)

type HypothesisObservationLink struct {
	ObservationID string `json:"observation_id"`
	Relationship  string `json:"relationship"`
}

type HypothesisRecord struct {
	ID                 string                      `json:"id"`
	EngagementID       string                      `json:"engagement_id"`
	TaskID             string                      `json:"task_id"`
	AssetID            string                      `json:"asset_id,omitempty"`
	Title              string                      `json:"title"`
	VulnerabilityClass string                      `json:"vulnerability_class"`
	Description        string                      `json:"description"`
	Status             HypothesisStatus            `json:"status"`
	Confidence         float64                     `json:"confidence"`
	Observations       []HypothesisObservationLink `json:"observations"`
	CreatedAt          string                      `json:"created_at"`
	UpdatedAt          string                      `json:"updated_at"`
}

type CreateHypothesisInput struct {
	ActorID            string
	EngagementID       string
	TaskID             string
	AssetID            string
	Title              string
	VulnerabilityClass string
	Description        string
	Confidence         float64
	ObservationIDs     []string
}

type HypothesisFilter struct {
	TaskID  string
	AssetID string
	Status  HypothesisStatus
	Limit   int
	Offset  int
}

func (s *Store) CreateHypothesis(
	ctx context.Context,
	in CreateHypothesisInput,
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
	title, err := requireBoundedText("hypothesis title", in.Title, maxHypothesisTitle)
	if err != nil {
		return "", err
	}
	class, err := requireBoundedText("vulnerability class", in.VulnerabilityClass, maxFindingClass)
	if err != nil {
		return "", err
	}
	description, err := optionalBoundedText("hypothesis description", in.Description, maxHypothesisDesc)
	if err != nil {
		return "", err
	}
	if err := validateConfidence(in.Confidence); err != nil {
		return "", err
	}

	observationIDs := make([]string, 0, len(in.ObservationIDs))
	if len(in.ObservationIDs) > 0 {
		observationIDs, err = normalizeIDs("observation IDs", in.ObservationIDs, 200)
		if err != nil {
			return "", err
		}
	}

	hypothesisID, err := newID("hypothesis")
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin hypothesis transaction: %w", err)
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
	for _, observationID := range observationIDs {
		if err := requireObservationCompatibilityTx(
			ctx, tx, observationID, task.ID, assetID,
		); err != nil {
			return "", err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO hypotheses (
			id, task_id, asset_id, title, vulnerability_class,
			description, status, confidence, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 'proposed', ?, ?, ?)
	`,
		hypothesisID, task.ID, nullIfEmpty(assetID), title, class,
		description, in.Confidence, timestamp(now), timestamp(now),
	); err != nil {
		return "", fmt.Errorf("insert hypothesis: %w", err)
	}

	for _, observationID := range observationIDs {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO hypothesis_observations (
				hypothesis_id, observation_id, relationship, created_at
			) VALUES (?, ?, 'supports', ?)
		`, hypothesisID, observationID, timestamp(now)); err != nil {
			return "", fmt.Errorf("link hypothesis observation: %w", err)
		}
	}

	if err := appendAuditTx(
		ctx, tx, task.EngagementID, task.ID, "operator", strings.TrimSpace(in.ActorID),
		"hypothesis.create", "hypothesis", hypothesisID, "proposed",
		map[string]any{
			"asset_id":            assetID,
			"vulnerability_class": class,
			"confidence":          in.Confidence,
			"observation_ids":     observationIDs,
		},
	); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit hypothesis: %w", err)
	}
	return hypothesisID, nil
}

func (s *Store) GetHypothesis(
	ctx context.Context,
	engagementID, hypothesisID string,
) (HypothesisRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return HypothesisRecord{}, err
	}
	if err := requireText("hypothesis ID", hypothesisID); err != nil {
		return HypothesisRecord{}, err
	}

	var record HypothesisRecord
	var assetID sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT h.id, t.engagement_id, h.task_id, h.asset_id, h.title,
		       h.vulnerability_class, h.description, h.status, h.confidence,
		       h.created_at, h.updated_at
		FROM hypotheses h
		JOIN tasks t ON t.id = h.task_id
		WHERE h.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(hypothesisID), strings.TrimSpace(engagementID)).Scan(
		&record.ID, &record.EngagementID, &record.TaskID, &assetID,
		&record.Title, &record.VulnerabilityClass, &record.Description,
		&record.Status, &record.Confidence, &record.CreatedAt, &record.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return HypothesisRecord{}, errors.New("hypothesis not found for this engagement")
	}
	if err != nil {
		return HypothesisRecord{}, fmt.Errorf("read hypothesis: %w", err)
	}
	record.AssetID = assetID.String
	record.Observations, err = s.hypothesisObservationLinks(ctx, record.ID)
	if err != nil {
		return HypothesisRecord{}, err
	}
	return record, nil
}

func (s *Store) ListHypotheses(
	ctx context.Context,
	engagementID string,
	filter HypothesisFilter,
) ([]HypothesisRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}
	if filter.Status != "" {
		if _, err := validateHypothesisStatus(filter.Status); err != nil {
			return nil, err
		}
	}
	limit, offset := normalizeLimit(filter.Limit, filter.Offset)

	var query strings.Builder
	query.WriteString(`
		SELECT h.id, t.engagement_id, h.task_id, h.asset_id, h.title,
		       h.vulnerability_class, h.description, h.status, h.confidence,
		       h.created_at, h.updated_at
		FROM hypotheses h
		JOIN tasks t ON t.id = h.task_id
		WHERE t.engagement_id = ?
	`)
	args := []any{strings.TrimSpace(engagementID)}
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		query.WriteString(" AND h.task_id = ?")
		args = append(args, taskID)
	}
	if assetID := strings.TrimSpace(filter.AssetID); assetID != "" {
		query.WriteString(" AND h.asset_id = ?")
		args = append(args, assetID)
	}
	if filter.Status != "" {
		query.WriteString(" AND h.status = ?")
		args = append(args, string(filter.Status))
	}
	query.WriteString(" ORDER BY h.created_at, h.id LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list hypotheses: %w", err)
	}
	defer rows.Close()

	var records []HypothesisRecord
	for rows.Next() {
		var record HypothesisRecord
		var assetID sql.NullString
		if err := rows.Scan(
			&record.ID, &record.EngagementID, &record.TaskID, &assetID,
			&record.Title, &record.VulnerabilityClass, &record.Description,
			&record.Status, &record.Confidence, &record.CreatedAt, &record.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan hypothesis: %w", err)
		}
		record.AssetID = assetID.String
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate hypotheses: %w", err)
	}

	for i := range records {
		records[i].Observations, err = s.hypothesisObservationLinks(ctx, records[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return records, nil
}

func (s *Store) LinkHypothesisObservation(
	ctx context.Context,
	actorID, engagementID, hypothesisID, observationID, relationship string,
) error {
	if err := requireText("actor ID", actorID); err != nil {
		return err
	}
	if err := requireText("engagement ID", engagementID); err != nil {
		return err
	}
	if err := requireText("hypothesis ID", hypothesisID); err != nil {
		return err
	}
	if err := requireText("observation ID", observationID); err != nil {
		return err
	}
	relationship = strings.ToLower(strings.TrimSpace(relationship))
	if relationship != "supports" && relationship != "contradicts" {
		return errors.New("relationship must be supports or contradicts")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin hypothesis link transaction: %w", err)
	}
	defer tx.Rollback()

	var taskID, hypothesisAssetID string
	err = tx.QueryRowContext(ctx, `
		SELECT h.task_id, COALESCE(h.asset_id, '')
		FROM hypotheses h
		JOIN tasks t ON t.id = h.task_id
		WHERE h.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(hypothesisID), strings.TrimSpace(engagementID)).Scan(
		&taskID, &hypothesisAssetID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("hypothesis not found for this engagement")
	}
	if err != nil {
		return fmt.Errorf("read hypothesis context: %w", err)
	}
	if err := requireObservationCompatibilityTx(
		ctx, tx, strings.TrimSpace(observationID), taskID, hypothesisAssetID,
	); err != nil {
		return err
	}

	var exists int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM hypothesis_observations
		WHERE hypothesis_id = ? AND observation_id = ?
	`, strings.TrimSpace(hypothesisID), strings.TrimSpace(observationID)).Scan(&exists); err != nil {
		return fmt.Errorf("check hypothesis observation link: %w", err)
	}
	if exists != 0 {
		return errors.New("hypothesis observation link already exists")
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO hypothesis_observations (
			hypothesis_id, observation_id, relationship, created_at
		) VALUES (?, ?, ?, ?)
	`, strings.TrimSpace(hypothesisID), strings.TrimSpace(observationID),
		relationship, timestamp(time.Now().UTC())); err != nil {
		return fmt.Errorf("link hypothesis observation: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, strings.TrimSpace(engagementID), taskID, "operator", strings.TrimSpace(actorID),
		"hypothesis.link_observation", "hypothesis", strings.TrimSpace(hypothesisID), relationship,
		map[string]any{
			"observation_id": strings.TrimSpace(observationID),
			"relationship":   relationship,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit hypothesis link: %w", err)
	}
	return nil
}

func (s *Store) UpdateHypothesisStatus(
	ctx context.Context,
	actorID, engagementID, hypothesisID string,
	status HypothesisStatus,
	reason string,
) error {
	if err := requireText("actor ID", actorID); err != nil {
		return err
	}
	if err := requireText("engagement ID", engagementID); err != nil {
		return err
	}
	if err := requireText("hypothesis ID", hypothesisID); err != nil {
		return err
	}
	status, err := validateHypothesisStatus(status)
	if err != nil {
		return err
	}
	reason, err = sanitizeOptionalBoundedText("status reason", reason, 2000)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin hypothesis status transaction: %w", err)
	}
	defer tx.Rollback()

	var taskID string
	err = tx.QueryRowContext(ctx, `
		SELECT h.task_id
		FROM hypotheses h
		JOIN tasks t ON t.id = h.task_id
		WHERE h.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(hypothesisID), strings.TrimSpace(engagementID)).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("hypothesis not found for this engagement")
	}
	if err != nil {
		return fmt.Errorf("read hypothesis context: %w", err)
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE hypotheses SET status = ?, updated_at = ? WHERE id = ?
	`, string(status), timestamp(now), strings.TrimSpace(hypothesisID)); err != nil {
		return fmt.Errorf("update hypothesis status: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, strings.TrimSpace(engagementID), taskID, "operator", strings.TrimSpace(actorID),
		"hypothesis.status", "hypothesis", strings.TrimSpace(hypothesisID), string(status),
		map[string]any{"reason": reason},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit hypothesis status: %w", err)
	}
	return nil
}

func (s *Store) hypothesisObservationLinks(
	ctx context.Context,
	hypothesisID string,
) ([]HypothesisObservationLink, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT observation_id, relationship
		FROM hypothesis_observations
		WHERE hypothesis_id = ?
		ORDER BY created_at, observation_id
	`, hypothesisID)
	if err != nil {
		return nil, fmt.Errorf("list hypothesis observations: %w", err)
	}
	defer rows.Close()

	var links []HypothesisObservationLink
	for rows.Next() {
		var link HypothesisObservationLink
		if err := rows.Scan(&link.ObservationID, &link.Relationship); err != nil {
			return nil, fmt.Errorf("scan hypothesis observation: %w", err)
		}
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate hypothesis observations: %w", err)
	}
	return links, nil
}

func validateHypothesisStatus(value HypothesisStatus) (HypothesisStatus, error) {
	switch value {
	case HypothesisProposed, HypothesisApproved, HypothesisTesting,
		HypothesisConfirmed, HypothesisRejected, HypothesisBlocked:
		return value, nil
	default:
		return "", errors.New("hypothesis status must be proposed, approved, testing, confirmed, rejected, or blocked")
	}
}

// Observations may be task-wide (empty asset). When both the hypothesis and
// observation specify an asset, they must identify the same asset.
func requireObservationCompatibilityTx(
	ctx context.Context,
	tx *sql.Tx,
	observationID, taskID, hypothesisAssetID string,
) error {
	var observationTaskID string
	var observationAssetID sql.NullString
	err := tx.QueryRowContext(ctx, `
		SELECT task_id, asset_id FROM observations WHERE id = ?
	`, observationID).Scan(&observationTaskID, &observationAssetID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("observation not found")
	}
	if err != nil {
		return fmt.Errorf("read observation task: %w", err)
	}
	if observationTaskID != taskID {
		return errors.New("observation belongs to a different task")
	}
	hypothesisAssetID = strings.TrimSpace(hypothesisAssetID)
	observationAssetIDValue := strings.TrimSpace(observationAssetID.String)
	if hypothesisAssetID != "" && observationAssetIDValue != "" &&
		hypothesisAssetID != observationAssetIDValue {
		return errors.New("observation asset must match the hypothesis asset")
	}
	return nil
}
