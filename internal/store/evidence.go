package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
)

type EvidenceRecord struct {
	ID             string          `json:"id"`
	EngagementID   string          `json:"engagement_id"`
	TaskID         string          `json:"task_id"`
	StorageKey     string          `json:"storage_key"`
	SHA256         string          `json:"sha256"`
	SizeBytes      int64           `json:"size_bytes"`
	MediaType      string          `json:"media_type"`
	EvidenceType   string          `json:"evidence_type"`
	CollectedAt    string          `json:"collected_at"`
	MetadataJSON   json.RawMessage `json:"metadata_json"`
	ApprovalStatus string          `json:"approval_status"`
	ApprovedBy     string          `json:"approved_by,omitempty"`
	ApprovedAt     string          `json:"approved_at,omitempty"`
	ApprovalReason string          `json:"approval_reason,omitempty"`
	FindingIDs     []string        `json:"finding_ids"`
}

type CreateEvidenceInput struct {
	ActorID      string
	EngagementID string
	TaskID       string
	FindingIDs   []string
	StorageKey   string
	SHA256       string
	SizeBytes    int64
	MediaType    string
	EvidenceType string
	CollectedAt  time.Time
	MetadataJSON json.RawMessage
}

type EvidenceFilter struct {
	TaskID         string
	FindingID      string
	EvidenceType   string
	ApprovalStatus string
	Limit          int
	Offset         int
}

type EvidenceIntegrity struct {
	ExpectedSHA256 string `json:"expected_sha256"`
	ActualSHA256   string `json:"actual_sha256"`
	ExpectedSize   int64  `json:"expected_size"`
	ActualSize     int64  `json:"actual_size"`
	Matches        bool   `json:"matches"`
}

func (s *Store) CreateEvidence(ctx context.Context, in CreateEvidenceInput) (string, error) {
	if err := requireText("actor ID", in.ActorID); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	if err := requireText("task ID", in.TaskID); err != nil {
		return "", err
	}

	findingIDs, err := normalizeIDs("finding IDs", in.FindingIDs, 100)
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(in.SHA256)
	if !validSHA256(sha) {
		return "", errors.New("SHA-256 must be 64 lowercase hexadecimal characters")
	}
	if in.SizeBytes < 0 || in.SizeBytes > MaxEvidenceArtifactBytes {
		return "", fmt.Errorf(
			"evidence size must be between 0 and %d bytes",
			MaxEvidenceArtifactBytes,
		)
	}
	storageKey := strings.TrimSpace(in.StorageKey)
	parts := strings.Split(storageKey, "/")
	if len(parts) != 2 || parts[0] != "objects" || parts[1] != sha ||
		path.Clean(storageKey) != storageKey {
		return "", errors.New("storage key must be objects/<sha256> for this evidence")
	}

	mediaType, err := requireBoundedText("media type", in.MediaType, maxEvidenceMediaType)
	if err != nil {
		return "", err
	}
	evidenceType, err := requireBoundedText("evidence type", in.EvidenceType, maxEvidenceType)
	if err != nil {
		return "", err
	}
	metadata, err := sanitizeJSONObject("evidence metadata", in.MetadataJSON, maxEvidenceMetadata)
	if err != nil {
		return "", err
	}
	collectedAt := normalizeCollectedAt(in.CollectedAt)
	evidenceID, err := newID("evidence")
	if err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin evidence transaction: %w", err)
	}
	defer tx.Rollback()

	task, err := loadTaskContextTx(ctx, tx, in.EngagementID, in.TaskID)
	if err != nil {
		return "", err
	}
	if err := findingsBelongToEngagementTx(ctx, tx, task.EngagementID, findingIDs); err != nil {
		return "", err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO evidence_objects (
			id, task_id, storage_key, sha256, size_bytes, media_type,
			evidence_type, collected_at, metadata_json, approval_status
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
	`,
		evidenceID, task.ID, storageKey, sha, in.SizeBytes, mediaType,
		evidenceType, collectedAt, string(metadata),
	); err != nil {
		return "", fmt.Errorf("insert evidence: %w", err)
	}

	for _, findingID := range findingIDs {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO finding_evidence (finding_id, evidence_id, relationship)
			VALUES (?, ?, 'supports')
		`, findingID, evidenceID); err != nil {
			return "", fmt.Errorf("link evidence to finding: %w", err)
		}
	}

	if err := appendAuditTx(
		ctx, tx, task.EngagementID, task.ID, "operator", strings.TrimSpace(in.ActorID),
		"evidence.create", "evidence", evidenceID, "pending",
		map[string]any{
			"task_id":       task.ID,
			"finding_ids":   findingIDs,
			"sha256":        sha,
			"size_bytes":    in.SizeBytes,
			"media_type":    mediaType,
			"evidence_type": evidenceType,
			"storage_key":   storageKey,
			"collected_at":  collectedAt,
		},
	); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit evidence: %w", err)
	}
	return evidenceID, nil
}

func (s *Store) RemoveUnreferencedEvidenceArtifact(
	ctx context.Context,
	root, storageKey string,
) error {
	var count int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM evidence_objects WHERE storage_key = ?
	`, strings.TrimSpace(storageKey)).Scan(&count); err != nil {
		return fmt.Errorf("check evidence artifact references: %w", err)
	}
	if count != 0 {
		return nil
	}
	return RemoveEvidenceArtifact(root, storageKey)
}

func (s *Store) GetEvidence(ctx context.Context, engagementID, evidenceID string) (EvidenceRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return EvidenceRecord{}, err
	}
	if err := requireText("evidence ID", evidenceID); err != nil {
		return EvidenceRecord{}, err
	}

	var record EvidenceRecord
	var metadata string
	var approvedBy, approvedAt sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT eo.id, t.engagement_id, eo.task_id, eo.storage_key,
		       eo.sha256, eo.size_bytes, eo.media_type, eo.evidence_type,
		       eo.collected_at, eo.metadata_json, eo.approval_status,
		       eo.approved_by, eo.approved_at, eo.approval_reason
		FROM evidence_objects eo
		JOIN tasks t ON t.id = eo.task_id
		WHERE eo.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(evidenceID), strings.TrimSpace(engagementID)).Scan(
		&record.ID, &record.EngagementID, &record.TaskID, &record.StorageKey,
		&record.SHA256, &record.SizeBytes, &record.MediaType,
		&record.EvidenceType, &record.CollectedAt, &metadata,
		&record.ApprovalStatus, &approvedBy, &approvedAt, &record.ApprovalReason,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return EvidenceRecord{}, errors.New("evidence not found for this engagement")
	}
	if err != nil {
		return EvidenceRecord{}, fmt.Errorf("read evidence: %w", err)
	}
	record.MetadataJSON, err = sanitizeStoredJSONObject(
		"evidence metadata", json.RawMessage(metadata),
	)
	if err != nil {
		return EvidenceRecord{}, err
	}
	record.ApprovedBy = approvedBy.String
	record.ApprovedAt = approvedAt.String
	record.ApprovalReason = sanitizeSensitiveString(record.ApprovalReason)
	record.FindingIDs, err = s.evidenceFindingIDs(ctx, record.ID)
	if err != nil {
		return EvidenceRecord{}, err
	}
	return record, nil
}

func (s *Store) ListEvidence(
	ctx context.Context,
	engagementID string,
	filter EvidenceFilter,
) ([]EvidenceRecord, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}
	if filter.ApprovalStatus != "" &&
		filter.ApprovalStatus != "pending" &&
		filter.ApprovalStatus != "approved" {
		return nil, errors.New("approval status must be pending or approved")
	}
	limit, offset := normalizeLimit(filter.Limit, filter.Offset)

	var query strings.Builder
	query.WriteString(`
		SELECT eo.id, t.engagement_id, eo.task_id, eo.storage_key,
		       eo.sha256, eo.size_bytes, eo.media_type, eo.evidence_type,
		       eo.collected_at, eo.metadata_json, eo.approval_status,
		       eo.approved_by, eo.approved_at, eo.approval_reason
		FROM evidence_objects eo
		JOIN tasks t ON t.id = eo.task_id
		WHERE t.engagement_id = ?
	`)
	args := []any{strings.TrimSpace(engagementID)}
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		query.WriteString(" AND eo.task_id = ?")
		args = append(args, taskID)
	}
	if findingID := strings.TrimSpace(filter.FindingID); findingID != "" {
		query.WriteString(`
			AND EXISTS (
				SELECT 1 FROM finding_evidence fe
				WHERE fe.evidence_id = eo.id AND fe.finding_id = ?
			)
		`)
		args = append(args, findingID)
	}
	if evidenceType := strings.TrimSpace(filter.EvidenceType); evidenceType != "" {
		query.WriteString(" AND eo.evidence_type = ?")
		args = append(args, evidenceType)
	}
	if filter.ApprovalStatus != "" {
		query.WriteString(" AND eo.approval_status = ?")
		args = append(args, filter.ApprovalStatus)
	}
	query.WriteString(" ORDER BY eo.collected_at, eo.id LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list evidence: %w", err)
	}
	defer rows.Close()

	var records []EvidenceRecord
	for rows.Next() {
		var record EvidenceRecord
		var metadata string
		var approvedBy, approvedAt sql.NullString
		if err := rows.Scan(
			&record.ID, &record.EngagementID, &record.TaskID, &record.StorageKey,
			&record.SHA256, &record.SizeBytes, &record.MediaType,
			&record.EvidenceType, &record.CollectedAt, &metadata,
			&record.ApprovalStatus, &approvedBy, &approvedAt,
			&record.ApprovalReason,
		); err != nil {
			return nil, fmt.Errorf("scan evidence: %w", err)
		}
		record.MetadataJSON, err = sanitizeStoredJSONObject(
			"evidence metadata", json.RawMessage(metadata),
		)
		if err != nil {
			return nil, err
		}
		record.ApprovedBy = approvedBy.String
		record.ApprovedAt = approvedAt.String
		record.ApprovalReason = sanitizeSensitiveString(record.ApprovalReason)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate evidence: %w", err)
	}

	for i := range records {
		records[i].FindingIDs, err = s.evidenceFindingIDs(ctx, records[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return records, nil
}

func (s *Store) ApproveEvidence(
	ctx context.Context,
	actorID, engagementID, evidenceID, reason string,
	evidenceRoots ...string,
) error {
	if err := requireText("actor ID", actorID); err != nil {
		return err
	}
	if err := requireText("engagement ID", engagementID); err != nil {
		return err
	}
	if err := requireText("evidence ID", evidenceID); err != nil {
		return err
	}
	evidenceRoot := ""
	if len(evidenceRoots) > 0 {
		evidenceRoot = evidenceRoots[0]
	}
	if strings.TrimSpace(evidenceRoot) == "" {
		return errors.New("evidence directory is required")
	}
	reason, err := sanitizeBoundedText("approval reason", reason, 2000)
	if err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin evidence approval transaction: %w", err)
	}
	defer tx.Rollback()

	var taskID, approvalStatus, storageKey, sha256 string
	var sizeBytes int64
	err = tx.QueryRowContext(ctx, `
		SELECT eo.task_id, eo.approval_status, eo.storage_key, eo.sha256, eo.size_bytes
		FROM evidence_objects eo
		JOIN tasks t ON t.id = eo.task_id
		WHERE eo.id = ? AND t.engagement_id = ?
	`, strings.TrimSpace(evidenceID), strings.TrimSpace(engagementID)).Scan(
		&taskID, &approvalStatus, &storageKey, &sha256, &sizeBytes,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("evidence not found for this engagement")
	}
	if err != nil {
		return fmt.Errorf("read evidence approval: %w", err)
	}
	if approvalStatus != "pending" {
		return errors.New("only pending evidence can be approved")
	}
	if err := verifyEvidenceArtifact(evidenceRoot, EvidenceRecord{
		StorageKey: storageKey,
		SHA256:     sha256,
		SizeBytes:  sizeBytes,
	}); err != nil {
		return fmt.Errorf("verify evidence artifact: %w", err)
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE evidence_objects
		SET approval_status = 'approved',
		    approved_by = ?,
		    approved_at = ?,
		    approval_reason = ?
		WHERE id = ?
	`, strings.TrimSpace(actorID), timestamp(now), reason,
		strings.TrimSpace(evidenceID)); err != nil {
		return fmt.Errorf("approve evidence: %w", err)
	}

	if err := appendAuditTx(
		ctx, tx, strings.TrimSpace(engagementID), taskID, "operator", strings.TrimSpace(actorID),
		"evidence.approve", "evidence", strings.TrimSpace(evidenceID), "approved",
		map[string]any{"reason": reason, "approved_at": timestamp(now)},
	); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit evidence approval: %w", err)
	}
	return nil
}

func (s *Store) VerifyEvidence(
	ctx context.Context,
	engagementID, evidenceID string,
	artifact io.Reader,
) (EvidenceIntegrity, error) {
	if artifact == nil {
		return EvidenceIntegrity{}, errors.New("artifact reader is required")
	}
	record, err := s.GetEvidence(ctx, engagementID, evidenceID)
	if err != nil {
		return EvidenceIntegrity{}, err
	}
	return verifyEvidenceReader(record, artifact)
}

func verifyEvidenceArtifact(root string, record EvidenceRecord) error {
	artifact, err := OpenEvidenceArtifact(root, record.StorageKey)
	if err != nil {
		return err
	}
	defer artifact.Close()

	integrity, err := verifyEvidenceReader(record, artifact)
	if err != nil {
		return err
	}
	if !integrity.Matches {
		return fmt.Errorf(
			"artifact does not match recorded content (sha256 %s, size %d)",
			integrity.ActualSHA256,
			integrity.ActualSize,
		)
	}
	return nil
}

func verifyEvidenceReader(record EvidenceRecord, artifact io.Reader) (EvidenceIntegrity, error) {
	hasher := sha256.New()
	actualSize, err := io.Copy(
		hasher,
		io.LimitReader(artifact, record.SizeBytes+1),
	)
	if err != nil {
		return EvidenceIntegrity{}, fmt.Errorf("read evidence artifact: %w", err)
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	return EvidenceIntegrity{
		ExpectedSHA256: record.SHA256,
		ActualSHA256:   actualSHA,
		ExpectedSize:   record.SizeBytes,
		ActualSize:     actualSize,
		Matches:        actualSize == record.SizeBytes && actualSHA == record.SHA256,
	}, nil
}

func (s *Store) evidenceFindingIDs(ctx context.Context, evidenceID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT finding_id FROM finding_evidence
		WHERE evidence_id = ?
		ORDER BY finding_id
	`, evidenceID)
	if err != nil {
		return nil, fmt.Errorf("list evidence findings: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan evidence finding: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate evidence findings: %w", err)
	}
	return ids, nil
}

func findingsBelongToEngagementTx(
	ctx context.Context,
	tx *sql.Tx,
	engagementID string,
	findingIDs []string,
) error {
	for _, findingID := range findingIDs {
		var count int
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM findings f
			JOIN tasks t ON t.id = f.task_id
			WHERE f.id = ? AND t.engagement_id = ?
		`, findingID, engagementID).Scan(&count); err != nil {
			return fmt.Errorf("validate finding engagement: %w", err)
		}
		if count == 0 {
			return fmt.Errorf("finding %s not found for this engagement", findingID)
		}
	}
	return nil
}
