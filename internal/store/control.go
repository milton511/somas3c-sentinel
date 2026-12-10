package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

type EngagementInput struct {
	Name    string
	Client  string
	Purpose string
}

type AuthorizationInput struct {
	EngagementID   string
	DocumentRef    string
	DocumentSHA256 string
	SignedBy       string
	StartsAt       time.Time
	ExpiresAt      time.Time
}

type ScopeInput struct {
	EngagementID string
	Kind         string
	Value        string
	Ports        []int
}

type auditPayload struct {
	EventID      string `json:"event_id"`
	EngagementID string `json:"engagement_id"`
	TaskID       string `json:"task_id"`
	ActorType    string `json:"actor_type"`
	ActorID      string `json:"actor_id"`
	Action       string `json:"action"`
	ObjectType   string `json:"object_type"`
	ObjectID     string `json:"object_id"`
	Outcome      string `json:"outcome"`
	DetailsJSON  string `json:"details_json"`
	PreviousHash string `json:"previous_hash"`
	CreatedAt    string `json:"created_at"`
}

func newID(prefix string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate identifier: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b), nil
}

func timestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func requireText(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return nil
}

func hashAudit(p auditPayload) (string, error) {
	encoded, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("serialize audit event: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func appendAuditTx(
	ctx context.Context,
	tx *sql.Tx,
	engagementID, taskID, actorType, actorID,
	action, objectType, objectID, outcome string,
	details any,
) error {
	if err := requireText("actor type", actorType); err != nil {
		return err
	}
	if err := requireText("actor ID", actorID); err != nil {
		return err
	}
	if err := requireText("action", action); err != nil {
		return err
	}
	if err := requireText("object type", objectType); err != nil {
		return err
	}
	if err := requireText("object ID", objectID); err != nil {
		return err
	}

	detailsJSON, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("encode audit details: %w", err)
	}

	eventID, err := newID("evt")
	if err != nil {
		return err
	}

	previousHash := ""
	err = tx.QueryRowContext(
		ctx,
		"SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1",
	).Scan(&previousHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read previous audit hash: %w", err)
	}

	p := auditPayload{
		EventID:      eventID,
		EngagementID: engagementID,
		TaskID:       taskID,
		ActorType:    actorType,
		ActorID:      actorID,
		Action:       action,
		ObjectType:   objectType,
		ObjectID:     objectID,
		Outcome:      outcome,
		DetailsJSON:  string(detailsJSON),
		PreviousHash: previousHash,
		CreatedAt:    timestamp(time.Now()),
	}

	eventHash, err := hashAudit(p)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_events (
			event_id, engagement_id, task_id,
			actor_type, actor_id, action,
			object_type, object_id, outcome,
			details_json, previous_hash, event_hash, created_at
		) VALUES (
			?, NULLIF(?, ''), NULLIF(?, ''),
			?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		)
	`,
		p.EventID, p.EngagementID, p.TaskID,
		p.ActorType, p.ActorID, p.Action,
		p.ObjectType, p.ObjectID, p.Outcome,
		p.DetailsJSON, p.PreviousHash, eventHash, p.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	return nil
}

func (s *Store) CreateEngagement(
	ctx context.Context,
	actor string,
	in EngagementInput,
) (string, error) {
	if err := requireText("actor", actor); err != nil {
		return "", err
	}
	if err := requireText("engagement name", in.Name); err != nil {
		return "", err
	}
	if len(in.Name) > 200 || len(in.Client) > 200 || len(in.Purpose) > 4000 {
		return "", errors.New("engagement field exceeds allowed length")
	}

	id, err := newID("eng")
	if err != nil {
		return "", err
	}
	now := timestamp(time.Now())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO engagements
			(id, name, client, purpose, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'draft', ?, ?)
	`, id, strings.TrimSpace(in.Name), strings.TrimSpace(in.Client),
		strings.TrimSpace(in.Purpose), now, now)
	if err != nil {
		return "", fmt.Errorf("create engagement: %w", err)
	}

	if err := appendAuditTx(ctx, tx, id, "", "operator", actor,
		"engagement.create", "engagement", id, "created",
		map[string]any{"name": in.Name, "client": in.Client}); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit engagement: %w", err)
	}
	return id, nil
}

func (s *Store) AddAuthorization(
	ctx context.Context,
	actor string,
	in AuthorizationInput,
) (string, error) {
	if err := requireText("actor", actor); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	if err := requireText("document reference", in.DocumentRef); err != nil {
		return "", err
	}
	if err := requireText("signer", in.SignedBy); err != nil {
		return "", err
	}

	decoded, err := hex.DecodeString(in.DocumentSHA256)
	if err != nil || len(decoded) != sha256.Size {
		return "", errors.New("document SHA-256 must be 64 hexadecimal characters")
	}
	if in.StartsAt.IsZero() || in.ExpiresAt.IsZero() ||
		!in.StartsAt.Before(in.ExpiresAt) {
		return "", errors.New("authorization start time must be before expiry")
	}

	id, err := newID("auth")
	if err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var status string
	if err := tx.QueryRowContext(ctx,
		"SELECT status FROM engagements WHERE id = ?",
		in.EngagementID,
	).Scan(&status); err != nil {
		return "", fmt.Errorf("engagement not found: %w", err)
	}
	if status == "closed" || status == "paused" {
		return "", fmt.Errorf("cannot add authorization to a %s engagement", status)
	}

	now := timestamp(time.Now())
	_, err = tx.ExecContext(ctx, `
		INSERT INTO authorizations (
			id, engagement_id, document_ref, document_sha256,
			signed_by, starts_at, expires_at, status, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
	`, id, in.EngagementID, in.DocumentRef, strings.ToLower(in.DocumentSHA256),
		in.SignedBy, timestamp(in.StartsAt), timestamp(in.ExpiresAt), now)
	if err != nil {
		return "", fmt.Errorf("record authorization: %w", err)
	}

	if err := appendAuditTx(ctx, tx, in.EngagementID, "", "operator", actor,
		"authorization.add", "authorization", id, "pending",
		map[string]any{
			"document_ref":    in.DocumentRef,
			"document_sha256": strings.ToLower(in.DocumentSHA256),
			"signed_by":       in.SignedBy,
			"starts_at":       timestamp(in.StartsAt),
			"expires_at":      timestamp(in.ExpiresAt),
		}); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit authorization: %w", err)
	}
	return id, nil
}

func (s *Store) ApproveAuthorization(
	ctx context.Context,
	actor, authorizationID string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var engagementID, startsAt, expiresAt, status string
	err = tx.QueryRowContext(ctx, `
		SELECT engagement_id, starts_at, expires_at, status
		FROM authorizations WHERE id = ?
	`, authorizationID).Scan(&engagementID, &startsAt, &expiresAt, &status)
	if err != nil {
		return fmt.Errorf("authorization not found: %w", err)
	}
	if status != "pending" {
		return fmt.Errorf("authorization must be pending; current status is %s", status)
	}

	now := time.Now().UTC()
	expiry, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return fmt.Errorf("invalid stored expiry: %w", err)
	}
	if !now.Before(expiry) {
		return errors.New("authorization has already expired")
	}

	approvedAt := timestamp(now)
	result, err := tx.ExecContext(ctx, `
		UPDATE authorizations
		SET status = 'approved', approved_by = ?, approved_at = ?
		WHERE id = ? AND status = 'pending'
	`, actor, approvedAt, authorizationID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("authorization approval state changed unexpectedly")
	}

	if err := appendAuditTx(ctx, tx, engagementID, "", "operator", actor,
		"authorization.approve", "authorization", authorizationID, "approved",
		map[string]any{"starts_at": startsAt, "expires_at": expiresAt}); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit authorization approval: %w", err)
	}
	return nil
}

func (s *Store) RevokeAuthorization(
	ctx context.Context,
	actor, authorizationID, reason string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("revocation reason", reason); err != nil {
		return err
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var engagementID, status string
	err = tx.QueryRowContext(ctx,
		"SELECT engagement_id, status FROM authorizations WHERE id = ?",
		authorizationID,
	).Scan(&engagementID, &status)
	if err != nil {
		return fmt.Errorf("authorization not found: %w", err)
	}
	if status != "pending" && status != "approved" {
		return fmt.Errorf("cannot revoke authorization in status %s", status)
	}

	_, err = tx.ExecContext(ctx,
		"UPDATE authorizations SET status = 'revoked' WHERE id = ?",
		authorizationID)
	if err != nil {
		return err
	}

	if err := appendAuditTx(ctx, tx, engagementID, "", "operator", actor,
		"authorization.revoke", "authorization", authorizationID, "revoked",
		map[string]any{"reason": reason}); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit authorization revocation: %w", err)
	}
	return nil
}

// LoadApprovedAuthorizationID returns the ID of the engagement's currently
// active approved authorization, selecting the one with the latest expiry. It
// returns an error when no such authorization exists.
func (s *Store) LoadApprovedAuthorizationID(
	ctx context.Context,
	engagementID string,
) (string, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin authorization read: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	rows, err := tx.QueryContext(ctx, `
		SELECT id, starts_at, expires_at
		FROM authorizations
		WHERE engagement_id = ?
		  AND status = 'approved'
	`, engagementID)
	if err != nil {
		return "", fmt.Errorf("query approved authorizations: %w", err)
	}
	defer rows.Close()

	var selectedID string
	var latestExpiry time.Time
	found := false

	for rows.Next() {
		var id, startsRaw, expiresRaw string
		if err := rows.Scan(&id, &startsRaw, &expiresRaw); err != nil {
			return "", fmt.Errorf("read authorization row: %w", err)
		}

		startsAt, err := time.Parse(time.RFC3339Nano, startsRaw)
		if err != nil {
			return "", fmt.Errorf("invalid authorization start timestamp: %w", err)
		}
		expiresAt, err := time.Parse(time.RFC3339Nano, expiresRaw)
		if err != nil {
			return "", fmt.Errorf("invalid authorization expiry timestamp: %w", err)
		}

		if !now.Before(startsAt) && now.Before(expiresAt) {
			if !found || expiresAt.After(latestExpiry) {
				latestExpiry = expiresAt
				selectedID = id
				found = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("iterate approved authorizations: %w", err)
	}

	if !found {
		return "", errors.New("no active approved authorization for engagement")
	}
	return selectedID, nil
}

// activeAuthorizationExpiryTx evaluates authorization timestamps as
// parsed instants. RFC3339Nano strings must never be compared lexicographically
// because their fractional-second precision is variable.
func activeAuthorizationExpiryTx(
	ctx context.Context,
	tx *sql.Tx,
	engagementID string,
	now time.Time,
) (time.Time, bool, error) {
	rows, err := tx.QueryContext(ctx, `
                SELECT starts_at, expires_at
                FROM authorizations
                WHERE engagement_id = ?
                  AND status = 'approved'
        `, engagementID)
	if err != nil {
		return time.Time{}, false, fmt.Errorf(
			"query approved authorizations: %w", err,
		)
	}

	now = now.UTC()
	var latestExpiry time.Time
	found := false

	for rows.Next() {
		var startsRaw, expiresRaw string
		if err := rows.Scan(&startsRaw, &expiresRaw); err != nil {
			_ = rows.Close()
			return time.Time{}, false, fmt.Errorf(
				"read authorization timestamps: %w", err,
			)
		}

		startsAt, err := time.Parse(time.RFC3339Nano, startsRaw)
		if err != nil {
			_ = rows.Close()
			return time.Time{}, false, fmt.Errorf(
				"invalid authorization start timestamp: %w", err,
			)
		}

		expiresAt, err := time.Parse(time.RFC3339Nano, expiresRaw)
		if err != nil {
			_ = rows.Close()
			return time.Time{}, false, fmt.Errorf(
				"invalid authorization expiry timestamp: %w", err,
			)
		}

		// Start is inclusive; expiry is exclusive.
		if !now.Before(startsAt) && now.Before(expiresAt) {
			if !found || expiresAt.After(latestExpiry) {
				latestExpiry = expiresAt.UTC()
				found = true
			}
		}
	}

	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return time.Time{}, false, fmt.Errorf(
			"iterate approved authorizations: %w", err,
		)
	}
	if err := rows.Close(); err != nil {
		return time.Time{}, false, fmt.Errorf(
			"close authorization rows: %w", err,
		)
	}

	return latestExpiry, found, nil
}

func authorizationActiveTx(
	ctx context.Context,
	tx *sql.Tx,
	engagementID string,
	now time.Time,
) (bool, error) {
	_, active, err := activeAuthorizationExpiryTx(
		ctx, tx, engagementID, now,
	)
	return active, err
}

func normalizeScope(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("scope value is required")
	}

	switch kind {
	case "domain":
		domain := strings.ToLower(strings.TrimSuffix(value, "."))
		if len(domain) > 253 || strings.Contains(domain, "*") ||
			strings.ContainsAny(domain, "/:@?# ") || net.ParseIP(domain) != nil {
			return "", errors.New("invalid domain; add exact hostnames, not wildcards or URLs")
		}
		if !isASCII(domain) {
			return "", errors.New("internationalized domain names must be converted to ASCII before registration")
		}
		labels := strings.Split(domain, ".")
		if len(labels) < 2 {
			return "", errors.New("domain must contain at least two labels")
		}
		for _, label := range labels {
			if len(label) == 0 || len(label) > 63 ||
				label[0] == '-' || label[len(label)-1] == '-' {
				return "", errors.New("invalid DNS label")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z') &&
					!(r >= '0' && r <= '9') && r != '-' {
					return "", errors.New("domain contains an invalid character")
				}
			}
		}
		return domain, nil

	case "ip":
		ip := net.ParseIP(value)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			return "", errors.New("invalid or non-unicast IP address")
		}
		return ip.String(), nil

	case "cidr":
		ip, network, err := net.ParseCIDR(value)
		if err != nil {
			return "", errors.New("invalid CIDR network")
		}
		ones, bits := network.Mask.Size()
		if (bits == 32 && ones < 16) || (bits == 128 && ones < 48) {
			return "", errors.New("CIDR is too broad; IPv4 must be /16 or narrower and IPv6 must be /48 or narrower")
		}
		if ip.IsUnspecified() || ip.IsMulticast() {
			return "", errors.New("unspecified and multicast CIDRs are not accepted")
		}
		return network.String(), nil

	default:
		return "", errors.New("scope kind must be domain, ip, or cidr")
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (s *Store) AddScopeAsset(
	ctx context.Context,
	actor string,
	in ScopeInput,
) (string, error) {
	if err := requireText("actor", actor); err != nil {
		return "", err
	}
	if err := requireText("engagement ID", in.EngagementID); err != nil {
		return "", err
	}
	canonical, err := normalizeScope(in.Kind, in.Value)
	if err != nil {
		return "", err
	}
	if len(in.Ports) == 0 {
		return "", errors.New("at least one permitted TCP port is required")
	}

	ports := append([]int(nil), in.Ports...)
	sort.Ints(ports)
	for i, port := range ports {
		if port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid port: %d", port)
		}
		if i > 0 && ports[i-1] == port {
			return "", fmt.Errorf("duplicate port: %d", port)
		}
	}

	scopeID, err := newID("scope")
	if err != nil {
		return "", err
	}
	assetID, err := newID("asset")
	if err != nil {
		return "", err
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var engagementStatus string
	if err := tx.QueryRowContext(ctx,
		"SELECT status FROM engagements WHERE id = ?",
		in.EngagementID).Scan(&engagementStatus); err != nil {
		return "", fmt.Errorf("engagement not found: %w", err)
	}
	if engagementStatus == "closed" || engagementStatus == "paused" {
		return "", fmt.Errorf("cannot add scope to a %s engagement", engagementStatus)
	}

	active, err := authorizationActiveTx(ctx, tx, in.EngagementID, time.Now())
	if err != nil {
		return "", err
	}
	if !active {
		return "", errors.New("no currently active approved authorization exists for this engagement")
	}

	now := timestamp(time.Now())
	_, err = tx.ExecContext(ctx, `
		INSERT INTO assets
			(id, kind, canonical_value, display_value, first_seen_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(kind, canonical_value)
		DO UPDATE SET last_seen_at = excluded.last_seen_at
	`, assetID, in.Kind, canonical, in.Value, now, now)
	if err != nil {
		return "", fmt.Errorf("register asset: %w", err)
	}

	if err := tx.QueryRowContext(ctx,
		"SELECT id FROM assets WHERE kind = ? AND canonical_value = ?",
		in.Kind, canonical).Scan(&assetID); err != nil {
		return "", err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO scope_assets
			(id, engagement_id, asset_id, status, source, created_at)
		VALUES (?, ?, ?, 'pending', 'manual', ?)
	`, scopeID, in.EngagementID, assetID, now)
	if err != nil {
		return "", fmt.Errorf("register engagement scope: %w", err)
	}

	for _, port := range ports {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO scope_asset_ports (scope_asset_id, port, protocol)
			VALUES (?, ?, 'tcp')
		`, scopeID, port); err != nil {
			return "", fmt.Errorf("register permitted port %d: %w", port, err)
		}
	}

	if err := recordAssetProvenanceTx(
		ctx, tx, scopeID, "registered", actor, "manual",
		map[string]any{
			"kind":  in.Kind,
			"value": canonical,
			"ports": ports,
		},
	); err != nil {
		return "", err
	}

	if err := appendAuditTx(ctx, tx, in.EngagementID, "", "operator", actor,
		"scope.add", "scope_asset", scopeID, "pending",
		map[string]any{
			"kind":  in.Kind,
			"value": canonical,
			"ports": ports,
		}); err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit scope asset: %w", err)
	}
	return scopeID, nil
}

func (s *Store) ApproveScopeAsset(
	ctx context.Context,
	actor, scopeID string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var engagementID, status string
	err = tx.QueryRowContext(ctx,
		"SELECT engagement_id, status FROM scope_assets WHERE id = ?",
		scopeID,
	).Scan(&engagementID, &status)
	if err != nil {
		return fmt.Errorf("scope asset not found: %w", err)
	}
	if status != "pending" {
		return fmt.Errorf("scope asset must be pending; current status is %s", status)
	}

	active, err := authorizationActiveTx(ctx, tx, engagementID, time.Now())
	if err != nil {
		return err
	}
	if !active {
		return errors.New("cannot approve scope without a currently active authorization")
	}

	now := timestamp(time.Now())
	_, err = tx.ExecContext(ctx, `
		UPDATE scope_assets
		SET status = 'approved', approved_by = ?, approved_at = ?
		WHERE id = ? AND status = 'pending'
	`, actor, now, scopeID)
	if err != nil {
		return err
	}

	if err := recordAssetProvenanceTx(
		ctx, tx, scopeID, "approved", actor, "manual",
		map[string]any{"approved_at": now},
	); err != nil {
		return err
	}

	if err := appendAuditTx(ctx, tx, engagementID, "", "operator", actor,
		"scope.approve", "scope_asset", scopeID, "approved",
		map[string]any{"approved_at": now}); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit scope approval: %w", err)
	}
	return nil
}

func (s *Store) RevokeScopeAsset(
	ctx context.Context,
	actor, scopeID, reason string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}
	if err := requireText("revocation reason", reason); err != nil {
		return err
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var engagementID, status string
	err = tx.QueryRowContext(ctx,
		"SELECT engagement_id, status FROM scope_assets WHERE id = ?",
		scopeID,
	).Scan(&engagementID, &status)
	if err != nil {
		return fmt.Errorf("scope asset not found: %w", err)
	}
	if status != "pending" && status != "approved" {
		return fmt.Errorf("cannot revoke scope asset in status %s", status)
	}

	_, err = tx.ExecContext(ctx,
		"UPDATE scope_assets SET status = 'revoked' WHERE id = ?",
		scopeID)
	if err != nil {
		return err
	}

	if err := recordAssetProvenanceTx(
		ctx, tx, scopeID, "revoked", actor, "manual",
		map[string]any{"reason": reason},
	); err != nil {
		return err
	}

	if err := appendAuditTx(ctx, tx, engagementID, "", "operator", actor,
		"scope.revoke", "scope_asset", scopeID, "revoked",
		map[string]any{"reason": reason}); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit scope revocation: %w", err)
	}
	return nil
}

// LoadApprovedScopeAssetIDs returns the IDs of every approved scope asset
// belonging to the engagement, sorted for determinism.
func (s *Store) LoadApprovedScopeAssetIDs(
	ctx context.Context,
	engagementID string,
) ([]string, error) {
	if err := requireText("engagement ID", engagementID); err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id
		FROM scope_assets
		WHERE engagement_id = ?
		  AND status = 'approved'
		ORDER BY id
	`, engagementID)
	if err != nil {
		return nil, fmt.Errorf("query approved scope assets: %w", err)
	}
	defer rows.Close()

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("read scope asset row: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate approved scope assets: %w", err)
	}
	return ids, nil
}

// VerifyAuditChain checks the global event sequence and every event digest.
// This detects accidental or unsophisticated modification; it is not a
// substitute for an externally anchored signature or protected backup.
func (s *Store) VerifyAuditChain(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			event_id,
			COALESCE(engagement_id, ''),
			COALESCE(task_id, ''),
			actor_type, actor_id, action,
			object_type, object_id, outcome,
			details_json, previous_hash, event_hash, created_at
		FROM audit_events
		ORDER BY sequence ASC
	`)
	if err != nil {
		return 0, fmt.Errorf("read audit chain: %w", err)
	}
	defer rows.Close()

	previous := ""
	count := 0

	for rows.Next() {
		var p auditPayload
		var storedHash string
		if err := rows.Scan(
			&p.EventID, &p.EngagementID, &p.TaskID,
			&p.ActorType, &p.ActorID, &p.Action,
			&p.ObjectType, &p.ObjectID, &p.Outcome,
			&p.DetailsJSON, &p.PreviousHash, &storedHash, &p.CreatedAt,
		); err != nil {
			return count, fmt.Errorf("read audit event: %w", err)
		}

		if p.PreviousHash != previous {
			return count, fmt.Errorf("audit chain link mismatch at event %s", p.EventID)
		}

		expected, err := hashAudit(p)
		if err != nil {
			return count, err
		}
		if expected != storedHash {
			return count, fmt.Errorf("audit digest mismatch at event %s", p.EventID)
		}

		previous = storedHash
		count++
	}

	if err := rows.Err(); err != nil {
		return count, err
	}
	return count, nil
}
