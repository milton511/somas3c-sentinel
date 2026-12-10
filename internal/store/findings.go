package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	defaultListLimit = 100
	maxListLimit     = 500
)

type ValidationState string

const (
	FindingSuspected    ValidationState = "suspected"
	FindingValidated    ValidationState = "validated"
	FindingRejected     ValidationState = "rejected"
	FindingInconclusive ValidationState = "inconclusive"
)

type FindingStatus string

const (
	FindingCandidate      FindingStatus = "candidate"
	FindingAccepted       FindingStatus = "accepted"
	FindingFixed          FindingStatus = "fixed"
	FindingRetestRequired FindingStatus = "retest_required"
)

type Finding struct {
	ID                 string          `json:"id"`
	EngagementID       string          `json:"engagement_id"`
	TaskID             string          `json:"task_id"`
	AssetID            string          `json:"asset_id,omitempty"`
	HypothesisID       string          `json:"hypothesis_id,omitempty"`
	Title              string          `json:"title"`
	Description        string          `json:"description"`
	VulnerabilityClass string          `json:"vulnerability_class"`
	Severity           string          `json:"severity"`
	Status             FindingStatus   `json:"status"`
	ValidationState    ValidationState `json:"validation_state"`
	Confidence         float64         `json:"confidence"`
	CWE                string          `json:"cwe,omitempty"`
	CVSSVector         string          `json:"cvss_vector,omitempty"`
	Remediation        string          `json:"remediation"`
	EvidenceIDs        []string        `json:"evidence_ids"`
	CreatedAt          string          `json:"created_at"`
	UpdatedAt          string          `json:"updated_at"`
}

type CreateFindingInput struct {
	ActorID            string
	EngagementID       string
	TaskID             string
	AssetID            string
	HypothesisID       string
	Title              string
	Description        string
	VulnerabilityClass string
	Severity           string
	Confidence         float64
	CWE                string
	CVSSVector         string
	Remediation        string
}

// FindingInput is a parsed, tool-derived finding ready to be recorded against
// an engagement and task. Adapters produce these from raw tool output.
type FindingInput struct {
	EngagementID       string
	TaskID             string
	AssetID            string
	HypothesisID       string
	Title              string
	Description        string
	VulnerabilityClass string
	Severity           string
	Confidence         float64
	CWE                string
	CVSSVector         string
	Remediation        string
}

type FindingFilter struct {
	TaskID          string
	AssetID         string
	Status          FindingStatus
	ValidationState ValidationState
	Severity        string
	Limit           int
	Offset          int
}

type AuditEventRecord struct {
	Sequence     int64  `json:"sequence"`
	EventID      string `json:"event_id"`
	EngagementID string `json:"engagement_id,omitempty"`
	TaskID       string `json:"task_id,omitempty"`
	ActorType    string `json:"actor_type"`
	ActorID      string `json:"actor_id"`
	Action       string `json:"action"`
	ObjectType   string `json:"object_type"`
	ObjectID     string `json:"object_id"`
	Outcome      string `json:"outcome"`
	DetailsJSON  string `json:"details_json"`
	PreviousHash string `json:"previous_hash"`
	EventHash    string `json:"event_hash"`
	CreatedAt    string `json:"created_at"`
}

func (s *Store) CreateFinding(ctx context.Context, in CreateFindingInput) (string, error) {
	if err := requireText("actor ID", in.ActorID); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	if err := requireText("task ID", in.TaskID); err != nil {
		return "", err
	}

	title, err := requireBoundedText("finding title", in.Title, maxFindingTitle)
	if err != nil {
		return "", err
	}
	class, err := requireBoundedText("vulnerability class", in.VulnerabilityClass, maxFindingClass)
	if err != nil {
		return "", err
	}
	description, err := optionalBoundedText("finding description", in.Description, maxFindingDescription)
	if err != nil {
		return "", err
	}
	remediation, err := optionalBoundedText("finding remediation", in.Remediation, maxFindingRemediation)
	if err != nil {
		return "", err
	}
	severity, err := validateFindingSeverity(in.Severity)
	if err != nil {
		return "", err
	}
	if err := validateConfidence(in.Confidence); err != nil {
		return "", err
	}
	cwe, err := optionalBoundedText("CWE", in.CWE, 64)
	if err != nil {
		return "", err
	}
	cvss, err := optionalBoundedText("CVSS vector", in.CVSSVector, 256)
	if err != nil {
		return "", err
	}

	now := time.Now().UTC()
	findingID, err := newID("finding")
	if err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin finding transaction: %w", err)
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

	hypothesisID := strings.TrimSpace(in.HypothesisID)
	if hypothesisID != "" {
		var hypothesisTaskID, hypothesisAssetID string
		err := tx.QueryRowContext(ctx, `
			SELECT task_id, COALESCE(asset_id, '')
			FROM hypotheses
			WHERE id = ?
		`, hypothesisID).Scan(&hypothesisTaskID, &hypothesisAssetID)
		if errors.Is(err, sql.ErrNoRows) {
			return "", errors.New("hypothesis not found")
		}
		if err != nil {
			return "", fmt.Errorf("read hypothesis: %w", err)
		}
		if hypothesisTaskID != task.ID {
			return "", errors.New("hypothesis belongs to a different task")
		}
		if assetID != "" && hypothesisAssetID != "" && assetID != hypothesisAssetID {
			return "", errors.New("finding asset must match the hypothesis asset")
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO findings (
			id, task_id, asset_id, hypothesis_id, title, description,
			vulnerability_class, severity, status, validation_state,
			confidence, cwe, cvss_vector, remediation, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'candidate', 'suspected', ?, ?, ?, ?, ?, ?)
	`,
		findingID, task.ID, nullIfEmpty(assetID), nullIfEmpty(hypothesisID),
		title, description, class, severity, in.Confidence,
		nullIfEmpty(cwe), nullIfEmpty(cvss), remediation,
		timestamp(now), timestamp(now),
	); err != nil {
		return "", fmt.Errorf("insert finding: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, task.EngagementID, task.ID, "operator", in.ActorID,
		"finding.create", "finding", findingID, "candidate",
		map[string]any{
			"asset_id":         assetID,
			"hypothesis_id":    hypothesisID,
			"vulnerability":    class,
			"severity":         severity,
			"confidence":       in.Confidence,
			"validation_state": string(FindingSuspected),
		},
	); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit finding: %w", err)
	}
	return findingID, nil
}

func (s *Store) GetFinding(ctx context.Context, engagementID, findingID string) (Finding, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return Finding{}, err
	}
	if err := requireText("finding ID", findingID); err != nil {
		return Finding{}, err
	}

	var finding Finding
	var assetID, hypothesisID, cwe, cvss sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT f.id, t.engagement_id, f.task_id, f.asset_id, f.hypothesis_id,
		       f.title, f.description, f.vulnerability_class, f.severity,
		       f.status, f.validation_state, f.confidence, f.cwe,
		       f.cvss_vector, f.remediation, f.created_at, f.updated_at
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		WHERE f.id = ? AND t.engagement_id = ?
	`, findingID, strings.TrimSpace(engagementID)).Scan(
		&finding.ID, &finding.EngagementID, &finding.TaskID, &assetID,
		&hypothesisID, &finding.Title, &finding.Description,
		&finding.VulnerabilityClass, &finding.Severity, &finding.Status,
		&finding.ValidationState, &finding.Confidence, &cwe, &cvss,
		&finding.Remediation, &finding.CreatedAt, &finding.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, errors.New("finding not found for this engagement")
	}
	if err != nil {
		return Finding{}, fmt.Errorf("read finding: %w", err)
	}
	finding.AssetID = assetID.String
	finding.HypothesisID = hypothesisID.String
	finding.CWE = cwe.String
	finding.CVSSVector = cvss.String
	finding.EvidenceIDs, err = s.findingEvidenceIDs(ctx, finding.ID)
	if err != nil {
		return Finding{}, err
	}
	return finding, nil
}

func (s *Store) ListFindings(ctx context.Context, engagementID string, filter FindingFilter) ([]Finding, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}
	if filter.ValidationState != "" {
		if _, err := validateValidationState(filter.ValidationState); err != nil {
			return nil, err
		}
	}
	if filter.Status != "" {
		if _, err := validateFindingStatus(filter.Status); err != nil {
			return nil, err
		}
	}
	if filter.Severity != "" {
		if _, err := validateFindingSeverity(filter.Severity); err != nil {
			return nil, err
		}
	}
	limit, offset := normalizeLimit(filter.Limit, filter.Offset)

	var query strings.Builder
	query.WriteString(`
		SELECT f.id, t.engagement_id, f.task_id, f.asset_id, f.hypothesis_id,
		       f.title, f.description, f.vulnerability_class, f.severity,
		       f.status, f.validation_state, f.confidence, f.cwe,
		       f.cvss_vector, f.remediation, f.created_at, f.updated_at
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		WHERE t.engagement_id = ?
	`)
	args := []any{strings.TrimSpace(engagementID)}
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		query.WriteString(" AND f.task_id = ?")
		args = append(args, taskID)
	}
	if assetID := strings.TrimSpace(filter.AssetID); assetID != "" {
		query.WriteString(" AND f.asset_id = ?")
		args = append(args, assetID)
	}
	if filter.Status != "" {
		query.WriteString(" AND f.status = ?")
		args = append(args, string(filter.Status))
	}
	if filter.ValidationState != "" {
		query.WriteString(" AND f.validation_state = ?")
		args = append(args, string(filter.ValidationState))
	}
	if filter.Severity != "" {
		severity, _ := validateFindingSeverity(filter.Severity)
		query.WriteString(" AND f.severity = ?")
		args = append(args, severity)
	}
	query.WriteString(" ORDER BY f.created_at, f.id LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()

	var findings []Finding
	for rows.Next() {
		var finding Finding
		var assetID, hypothesisID, cwe, cvss sql.NullString
		if err := rows.Scan(
			&finding.ID, &finding.EngagementID, &finding.TaskID, &assetID,
			&hypothesisID, &finding.Title, &finding.Description,
			&finding.VulnerabilityClass, &finding.Severity, &finding.Status,
			&finding.ValidationState, &finding.Confidence, &cwe, &cvss,
			&finding.Remediation, &finding.CreatedAt, &finding.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		finding.AssetID = assetID.String
		finding.HypothesisID = hypothesisID.String
		finding.CWE = cwe.String
		finding.CVSSVector = cvss.String
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate findings: %w", err)
	}

	for i := range findings {
		findings[i].EvidenceIDs, err = s.findingEvidenceIDs(ctx, findings[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return findings, nil
}

func (s *Store) UpdateFindingValidation(
	ctx context.Context,
	actorID, engagementID, findingID string,
	state ValidationState,
	note string,
	evidenceRoots ...string,
) error {
	if err := requireText("actor ID", actorID); err != nil {
		return err
	}
	if err := requireText("engagement ID", engagementID); err != nil {
		return err
	}
	if err := requireText("finding ID", findingID); err != nil {
		return err
	}
	state, err := validateValidationState(state)
	if err != nil {
		return err
	}
	note, err = optionalBoundedText("validation note", note, 2000)
	if err != nil {
		return err
	}
	evidenceRoot := ""
	if len(evidenceRoots) > 0 {
		evidenceRoot = evidenceRoots[0]
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin finding validation transaction: %w", err)
	}
	defer tx.Rollback()

	var taskID string
	err = tx.QueryRowContext(ctx, `
		SELECT f.task_id
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		WHERE f.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(findingID), strings.TrimSpace(engagementID)).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("finding not found for this engagement")
	}
	if err != nil {
		return fmt.Errorf("read finding context: %w", err)
	}

	approvedEvidence := 0
	if state == FindingValidated {
		if strings.TrimSpace(evidenceRoot) == "" {
			return errors.New("evidence directory is required to validate a finding")
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT eo.storage_key, eo.sha256, eo.size_bytes
			FROM finding_evidence fe
			JOIN evidence_objects eo ON eo.id = fe.evidence_id
			WHERE fe.finding_id = ? AND eo.approval_status = 'approved'
			ORDER BY eo.id
		`, strings.TrimSpace(findingID))
		if err != nil {
			return fmt.Errorf("read approved evidence: %w", err)
		}
		var records []EvidenceRecord
		for rows.Next() {
			var record EvidenceRecord
			if err := rows.Scan(&record.StorageKey, &record.SHA256, &record.SizeBytes); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan approved evidence: %w", err)
			}
			records = append(records, record)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate approved evidence: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close approved evidence: %w", err)
		}
		if len(records) == 0 {
			return errors.New("finding cannot be validated without approved evidence")
		}
		for _, record := range records {
			if err := verifyEvidenceArtifact(evidenceRoot, record); err != nil {
				return fmt.Errorf("verify approved evidence: %w", err)
			}
		}
		approvedEvidence = len(records)
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings
		SET validation_state = ?, updated_at = ?
		WHERE id = ?
	`, string(state), timestamp(now), strings.TrimSpace(findingID)); err != nil {
		return fmt.Errorf("update finding validation: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, strings.TrimSpace(engagementID), taskID, "operator", strings.TrimSpace(actorID),
		"finding.validate", "finding", strings.TrimSpace(findingID), string(state),
		map[string]any{
			"has_note":                note != "",
			"approved_evidence_count": approvedEvidence,
		},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit finding validation: %w", err)
	}
	return nil
}

func (s *Store) UpdateFindingStatus(
	ctx context.Context,
	actorID, engagementID, findingID string,
	status FindingStatus,
	reason string,
) error {
	if err := requireText("actor ID", actorID); err != nil {
		return err
	}
	if err := requireText("engagement ID", engagementID); err != nil {
		return err
	}
	if err := requireText("finding ID", findingID); err != nil {
		return err
	}
	status, err := validateFindingStatus(status)
	if err != nil {
		return err
	}
	reason, err = sanitizeOptionalBoundedText("status reason", reason, 2000)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin finding status transaction: %w", err)
	}
	defer tx.Rollback()

	var taskID string
	err = tx.QueryRowContext(ctx, `
		SELECT f.task_id
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		WHERE f.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(findingID), strings.TrimSpace(engagementID)).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("finding not found for this engagement")
	}
	if err != nil {
		return fmt.Errorf("read finding context: %w", err)
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings SET status = ?, updated_at = ? WHERE id = ?
	`, string(status), timestamp(now), strings.TrimSpace(findingID)); err != nil {
		return fmt.Errorf("update finding status: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, strings.TrimSpace(engagementID), taskID, "operator", strings.TrimSpace(actorID),
		"finding.status", "finding", strings.TrimSpace(findingID), string(status),
		map[string]any{"reason": reason},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit finding status: %w", err)
	}
	return nil
}

func (s *Store) ListFindingHistory(
	ctx context.Context,
	engagementID, findingID string,
) ([]AuditEventRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}
	if err := requireText("finding ID", findingID); err != nil {
		return nil, err
	}

	var exists int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM findings f
		JOIN tasks t ON t.id = f.task_id
		WHERE f.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(findingID), strings.TrimSpace(engagementID)).Scan(&exists); err != nil {
		return nil, fmt.Errorf("validate finding history: %w", err)
	}
	if exists == 0 {
		return nil, errors.New("finding not found for this engagement")
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT sequence, event_id, COALESCE(engagement_id, ''),
		       COALESCE(task_id, ''), actor_type, actor_id, action,
		       object_type, object_id, outcome, details_json,
		       previous_hash, event_hash, created_at
		FROM audit_events
		WHERE engagement_id = ? AND object_type = 'finding' AND object_id = ?
		ORDER BY sequence
	`, strings.TrimSpace(engagementID), strings.TrimSpace(findingID))
	if err != nil {
		return nil, fmt.Errorf("list finding history: %w", err)
	}
	defer rows.Close()

	var events []AuditEventRecord
	for rows.Next() {
		var event AuditEventRecord
		if err := rows.Scan(
			&event.Sequence, &event.EventID, &event.EngagementID,
			&event.TaskID, &event.ActorType, &event.ActorID, &event.Action,
			&event.ObjectType, &event.ObjectID, &event.Outcome,
			&event.DetailsJSON, &event.PreviousHash, &event.EventHash,
			&event.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan finding history: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate finding history: %w", err)
	}
	return events, nil
}

func (s *Store) findingEvidenceIDs(ctx context.Context, findingID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT evidence_id FROM finding_evidence
		WHERE finding_id = ?
		ORDER BY evidence_id
	`, findingID)
	if err != nil {
		return nil, fmt.Errorf("list finding evidence: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan finding evidence: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate finding evidence: %w", err)
	}
	return ids, nil
}

func normalizeLimit(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func nullIfEmpty(value string) any {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return value
}
