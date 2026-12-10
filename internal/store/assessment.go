package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	maxFindingTitle       = 200
	maxFindingDescription = 20000
	maxFindingClass       = 200
	maxFindingRemediation = 20000
	maxEvidenceType       = 128
	maxEvidenceMediaType  = 256
	maxEvidenceStorageKey = 512
	maxEvidenceMetadata   = 16 << 10
	maxInvocationArgs     = 32 << 10
	maxInvocationSummary  = 4000
	maxInvocationError    = 2000
	maxObservationValue   = 20000
	maxHypothesisTitle    = 200
	maxHypothesisDesc     = 20000
	maxRetestNotes        = 10000
)

// ErrTaskNotFound is returned when a finding references a task that does not
// exist for the given engagement. Callers that tolerate missing tasks (such as
// the runner's finding-recording loop) can detect it with errors.Is.
var ErrTaskNotFound = errors.New("task not found for this engagement")

type taskContext struct {
	ID              string
	EngagementID    string
	AuthorizationID string
	Status          string
	Phase           string
}

func loadTaskContextTx(
	ctx context.Context,
	tx *sql.Tx,
	engagementID, taskID string,
) (taskContext, error) {
	var task taskContext

	if err := requireText("engagement ID", engagementID); err != nil {
		return task, err
	}
	if err := requireText("task ID", taskID); err != nil {
		return task, err
	}

	engagementID = strings.TrimSpace(engagementID)
	taskID = strings.TrimSpace(taskID)

	err := tx.QueryRowContext(ctx, `
		SELECT id, engagement_id, authorization_id, status, phase
		FROM tasks
		WHERE id = ? AND engagement_id = ?
	`, taskID, engagementID).Scan(
		&task.ID,
		&task.EngagementID,
		&task.AuthorizationID,
		&task.Status,
		&task.Phase,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return task, ErrTaskNotFound
	}
	if err != nil {
		return task, fmt.Errorf("read task context: %w", err)
	}
	return task, nil
}

func requireTaskAssetApprovedTx(
	ctx context.Context,
	tx *sql.Tx,
	task taskContext,
	assetID string,
) error {
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return nil
	}

	var count int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM task_scope_assets tsa
		JOIN scope_assets sa ON sa.id = tsa.scope_asset_id
		WHERE tsa.task_id = ?
		  AND sa.asset_id = ?
		  AND sa.engagement_id = ?
		  AND sa.status = 'approved'
	`, task.ID, assetID, task.EngagementID).Scan(&count); err != nil {
		return fmt.Errorf("validate task asset scope: %w", err)
	}
	if count == 0 {
		return errors.New("asset is not approved for the task's engagement scope")
	}
	return nil
}

func normalizeIDs(field string, ids []string, max int) ([]string, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("%s is required", field)
	}
	if len(ids) > max {
		return nil, fmt.Errorf("%s cannot contain more than %d entries", field, max)
	}

	seen := make(map[string]struct{}, len(ids))
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, fmt.Errorf("%s cannot contain empty IDs", field)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result, nil
}

func requireBoundedText(field, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	return value, nil
}

func optionalBoundedText(field, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	return value, nil
}

func validateConfidence(value float64) error {
	if value < 0.0 || value > 1.0 {
		return errors.New("confidence must be between 0.0 and 1.0")
	}
	return nil
}

func validateFindingSeverity(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "info", "low", "medium", "high", "critical":
		return value, nil
	default:
		return "", errors.New("severity must be info, low, medium, high, or critical")
	}
}

func validateValidationState(value ValidationState) (ValidationState, error) {
	switch value {
	case FindingSuspected, FindingValidated, FindingRejected, FindingInconclusive:
		return value, nil
	default:
		return "", errors.New("validation state must be suspected, validated, rejected, or inconclusive")
	}
}

func validateFindingStatus(value FindingStatus) (FindingStatus, error) {
	switch value {
	case FindingCandidate, FindingAccepted, FindingFixed, FindingRetestRequired:
		return value, nil
	default:
		return "", errors.New("finding status must be candidate, accepted, fixed, or retest_required")
	}
}

func validateObservationValue(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("observation value is required")
	}
	if len(value) > maxObservationValue {
		return "", fmt.Errorf("observation value exceeds %d bytes", maxObservationValue)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return "", errors.New("observation value contains a NUL byte")
	}
	return value, nil
}

func validateJSONObject(
	field string,
	raw json.RawMessage,
	max int,
) (json.RawMessage, error) {
	if len(raw) == 0 {
		return json.RawMessage(`{}`), nil
	}
	if len(raw) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, fmt.Errorf("%s must be a JSON object: %w", field, err)
	}
	if object == nil {
		return nil, fmt.Errorf("%s must be a JSON object", field)
	}
	encoded, err := json.Marshal(object)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", field, err)
	}
	if len(encoded) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes after normalization", field, max)
	}
	return encoded, nil
}

func sanitizeJSONObject(
	field string,
	raw json.RawMessage,
	max int,
) (json.RawMessage, error) {
	normalized, err := validateJSONObject(field, raw, max)
	if err != nil {
		return nil, err
	}
	var object map[string]any
	if err := json.Unmarshal(normalized, &object); err != nil {
		return nil, fmt.Errorf("decode %s: %w", field, err)
	}
	sanitized := sanitizeJSONValue(object)
	encoded, err := json.Marshal(sanitized)
	if err != nil {
		return nil, fmt.Errorf("encode sanitized %s: %w", field, err)
	}
	if len(encoded) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes after sanitization", field, max)
	}
	return encoded, nil
}

const secretValuePattern = `(?:'[^']*'|"[^"]*"|[^\s,;&]+)`

var (
	authorizationRedactor = regexp.MustCompile(
		`(?i)((?:proxy-)?authorization\s*[:=]\s*)(?:(?:bearer|basic|token)\s+)?` + secretValuePattern,
	)
	secretKVRedactor = regexp.MustCompile(
		`(?i)(\b(?:password|passwd|passphrase|pass|pwd|secret|token|api[-_]?key|` +
			`access[-_]?key|private[-_]?key|client[-_]?secret|session(?:[-_]?id)?|` +
			`cookie|signature)\s*[:=]\s*)` + secretValuePattern,
	)
	secretOptionPattern = regexp.MustCompile(
		`(?i)^--?(?:password|passwd|passphrase|pass|pwd|secret|token|` +
			`api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret|` +
			`authorization|cookie|session|signature)(?:=.*)?$`,
	)
	secretFlagRedactor = regexp.MustCompile(
		`(?i)((?:^|\s)--?(?:password|passwd|passphrase|pass|pwd|secret|token|` +
			`api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret|` +
			`authorization|cookie|session|signature)\s+)` +
			`(?:(?:bearer|basic|token)\s+)?` + secretValuePattern,
	)
	urlUserinfoRedactor = regexp.MustCompile(
		`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@`,
	)
)

func sanitizeJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, child := range typed {
			if isSecretKey(key) {
				result[key] = "[REDACTED]"
				continue
			}
			result[key] = sanitizeJSONValue(child)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for i := 0; i < len(typed); i++ {
			if option, ok := typed[i].(string); ok &&
				isSecretOption(option) && i+1 < len(typed) {
				result[i] = sanitizeJSONValue(typed[i])
				result[i+1] = "[REDACTED]"
				i++
				continue
			}
			result[i] = sanitizeJSONValue(typed[i])
		}
		return result
	case string:
		return sanitizeSensitiveString(typed)
	default:
		return value
	}
}

func sanitizeStoredJSONObject(
	field string,
	raw json.RawMessage,
) (json.RawMessage, error) {
	if strings.TrimSpace(string(raw)) == "" {
		return json.RawMessage(`{}`), nil
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, fmt.Errorf("%s must be a JSON object: %w", field, err)
	}
	if object == nil {
		return json.RawMessage(`{}`), nil
	}
	encoded, err := json.Marshal(sanitizeJSONValue(object))
	if err != nil {
		return nil, fmt.Errorf("encode sanitized %s: %w", field, err)
	}
	return encoded, nil
}

func sanitizeSensitiveString(value string) string {
	if value == "" {
		return value
	}
	if strings.Contains(value, "://") {
		if redacted, ok := redactURLSecrets(value); ok {
			value = redacted
		}
		value = urlUserinfoRedactor.ReplaceAllString(value, `${1}[REDACTED]@`)
	}
	value = authorizationRedactor.ReplaceAllString(value, `${1}[REDACTED]`)
	value = secretFlagRedactor.ReplaceAllString(value, `${1}[REDACTED]`)
	value = secretKVRedactor.ReplaceAllString(value, `${1}[REDACTED]`)
	return value
}

func redactURLSecrets(value string) (string, bool) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" {
		return value, false
	}
	changed := false
	if parsed.User != nil {
		parsed.User = url.User("[REDACTED]")
		changed = true
	}
	query := parsed.Query()
	for key := range query {
		if isSecretKey(key) {
			query.Set(key, "[REDACTED]")
			changed = true
		}
	}
	if changed {
		parsed.RawQuery = query.Encode()
		return parsed.String(), true
	}
	return value, false
}

func isSecretOption(value string) bool {
	return secretOptionPattern.MatchString(strings.TrimSpace(value))
}

func isSecretKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.NewReplacer("-", "_", " ", "_", ".", "_").Replace(key)
	switch key {
	case "pass", "pwd", "auth", "x_auth", "bearer", "sig", "apikey":
		return true
	}
	for _, marker := range []string{
		"password",
		"passwd",
		"passphrase",
		"secret",
		"token",
		"api_key",
		"auth_key",
		"authorization",
		"cookie",
		"session",
		"private_key",
		"credential",
		"access_key",
		"signature",
	} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func sanitizeBoundedText(field, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	value = sanitizeSensitiveString(value)
	if len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes after sanitization", field, max)
	}
	return value, nil
}

func sanitizeOptionalBoundedText(field, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	value = sanitizeSensitiveString(value)
	if len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes after sanitization", field, max)
	}
	return value, nil
}

func normalizeCollectedAt(value time.Time) string {
	if value.IsZero() {
		value = time.Now().UTC()
	}
	return timestamp(value)
}
