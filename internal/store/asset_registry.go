// Package store provides the Somas3c Sentinel data store. This file adds the
// asset registry: canonical asset inventory, engagement-scoped scope
// associations, and append-only provenance.

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// AssetInput describes a canonical asset to register for an engagement.
// Registration never carries or grants scope ports; ports are managed only by
// the separate scope lifecycle.
type AssetInput struct {
	Kind         string `json:"kind"`          // domain, ip, cidr, url, service, endpoint, repository, cloud_resource
	Value        string `json:"value"`         // raw user input
	DisplayValue string `json:"display_value"` // optional display form
}

// AssetRegistrationResult is the result of registering an asset for an
// engagement. It reports both the global asset identity and the
// engagement-specific scope association.
type AssetRegistrationResult struct {
	AssetID                 string
	ScopeAssetID            string
	ScopeStatus             string
	AssetCreated            bool
	ScopeAssociationCreated bool
}

// ErrUnsupportedAssetKind is returned when a canonicalizer is not implemented
// for the requested asset kind.
var ErrUnsupportedAssetKind = errors.New("unsupported asset kind")

// RegisterAssetForEngagement atomically registers an asset for an engagement.
//
// It:
//  1. Validates the engagement exists.
//  2. Canonicalizes the input value for the given kind.
//  3. Creates or retrieves the canonical global asset.
//  4. Creates or retrieves the engagement-specific scope association
//     (pending on first registration).
//  5. Records provenance.
//  6. Appends an audit event.
//
// All writes commit or roll back together. Repeated registration never resets
// an existing association's status (approved/rejected/revoked are preserved).
func (s *Store) RegisterAssetForEngagement(
	ctx context.Context,
	actor, engagementID string,
	input AssetInput,
) (AssetRegistrationResult, error) {
	var result AssetRegistrationResult

	if err := requireText("actor", actor); err != nil {
		return result, err
	}
	if err := requireText("engagement ID", engagementID); err != nil {
		return result, err
	}
	if err := requireText("asset kind", input.Kind); err != nil {
		return result, err
	}
	if err := requireText("asset value", input.Value); err != nil {
		return result, err
	}
	actor = strings.TrimSpace(actor)
	engagementID = strings.TrimSpace(engagementID)

	// Canonicalize before any database access so invalid input is rejected
	// before we touch the database.
	canonical, err := canonicalizeAsset(input.Kind, input.Value)
	if err != nil {
		return result, err
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return result, fmt.Errorf("begin asset registration: %w", err)
	}
	defer tx.Rollback()

	// Validate the engagement exists.
	var engagementExists int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM engagements WHERE id = ?
	`, engagementID).Scan(&engagementExists); err != nil {
		return result, fmt.Errorf("read engagement: %w", err)
	}
	if engagementExists == 0 {
		return result, fmt.Errorf("engagement %s not found", engagementID)
	}

	// Create or retrieve the canonical global asset.
	assetID, assetCreated, err := createOrRetrieveAsset(ctx, tx, input.Kind, canonical, input.DisplayValue)
	if err != nil {
		return result, fmt.Errorf("register asset: %w", err)
	}
	result.AssetID = assetID
	result.AssetCreated = assetCreated

	// Create or retrieve the engagement-specific scope association. Existing
	// associations keep their status; ports are never read from registration
	// input or granted here.
	scopeID, scopeStatus, scopeCreated, err := linkAssetToEngagement(
		ctx, tx, engagementID, assetID,
	)
	if err != nil {
		return result, fmt.Errorf("link asset to engagement: %w", err)
	}
	result.ScopeAssetID = scopeID
	result.ScopeStatus = scopeStatus
	result.ScopeAssociationCreated = scopeCreated

	// Provenance and audit records describe a lifecycle change. A repeated
	// registration is idempotent and must not create duplicate records.
	if scopeCreated {
		if err := recordAssetProvenanceTx(
			ctx, tx, scopeID, "registered", actor, "manual",
			map[string]any{
				"asset_id":        assetID,
				"kind":            input.Kind,
				"canonical_value": canonical,
			},
		); err != nil {
			return result, fmt.Errorf("record provenance: %w", err)
		}

		if err := appendAuditTx(
			ctx, tx, engagementID, "", "operator", actor,
			"asset.register", "scope_asset", scopeID, "registered",
			map[string]any{
				"asset_id":        assetID,
				"scope_asset_id":  scopeID,
				"kind":            input.Kind,
				"value":           input.Value,
				"canonical_value": canonical,
				"scope_status":    scopeStatus,
			},
		); err != nil {
			return result, err
		}
	}

	if err := tx.Commit(); err != nil {
		return result, fmt.Errorf("commit asset registration: %w", err)
	}
	return result, nil
}

// createOrRetrieveAsset inserts a canonical asset if it does not exist and
// returns its ID and whether it was newly created.
func createOrRetrieveAsset(
	ctx context.Context,
	tx *sql.Tx,
	kind, canonicalValue, displayValue string,
) (string, bool, error) {
	nowText := timestamp(time.Now().UTC())
	assetID, err := newID("asset")
	if err != nil {
		return "", false, fmt.Errorf("generate asset ID: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO assets (id, kind, canonical_value, display_value,
			first_seen_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(kind, canonical_value) DO NOTHING
	`,
		assetID, kind, canonicalValue, displayValue,
		nowText, nowText,
	)
	if err != nil {
		return "", false, fmt.Errorf("insert asset: %w", err)
	}
	rowsAffected, _ := result.RowsAffected()
	if rowsAffected > 0 {
		// Newly inserted row - return its ID and created=true.
		return assetID, true, nil
	}
	// Already existed - retrieve existing ID.
	var id string
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM assets WHERE kind = ? AND canonical_value = ?
	`, kind, canonicalValue).Scan(&id); err != nil {
		return "", false, fmt.Errorf("read existing asset ID: %w", err)
	}
	return id, false, nil
}

// linkAssetToEngagement creates or retrieves the engagement-specific scope
// association for an asset. New associations are created with status
// "pending" and no ports. Existing associations keep their current status and
// ports; registration never resets or expands scope.
func linkAssetToEngagement(
	ctx context.Context,
	tx *sql.Tx,
	engagementID, assetID string,
) (scopeID, status string, created bool, err error) {
	var existingID, existingStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT id, status FROM scope_assets
		WHERE engagement_id = ? AND asset_id = ?
	`, engagementID, assetID).Scan(&existingID, &existingStatus)
	if err == nil {
		return existingID, existingStatus, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", false, fmt.Errorf("lookup scope association: %w", err)
	}

	scopeID, err = newID("scope")
	if err != nil {
		return "", "", false, fmt.Errorf("generate scope ID: %w", err)
	}
	nowText := timestamp(time.Now().UTC())

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO scope_assets (id, engagement_id, asset_id, status, source, created_at)
		VALUES (?, ?, ?, 'pending', 'manual', ?)
	`, scopeID, engagementID, assetID, nowText); err != nil {
		return "", "", false, fmt.Errorf("create scope association: %w", err)
	}

	return scopeID, "pending", true, nil
}

// recordAssetProvenanceTx appends one lifecycle provenance event inside the
// caller's transaction. Provenance is append-only and must commit with the
// lifecycle change it describes.
func recordAssetProvenanceTx(
	ctx context.Context,
	tx *sql.Tx,
	scopeAssetID, action, actor, source string,
	details map[string]any,
) error {
	provenanceID, err := newID("prov")
	if err != nil {
		return fmt.Errorf("generate provenance ID: %w", err)
	}
	detailsJSON, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("encode provenance details: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO asset_provenance (
			id, scope_asset_id, action, actor, source,
			confidence, details_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`,
		provenanceID, scopeAssetID, action, actor, source,
		1.0, string(detailsJSON), timestamp(time.Now().UTC()),
	); err != nil {
		return fmt.Errorf("record provenance: %w", err)
	}
	return nil
}

// canonicalizeAsset canonicalizes an asset value for the given kind.
func canonicalizeAsset(kind, value string) (string, error) {
	switch kind {
	case "domain":
		return canonicalizeDomain(value)
	case "ip":
		return canonicalizeIP(value)
	case "cidr":
		return canonicalizeCIDR(value)
	case "url":
		return canonicalizeURL(value)
	case "service":
		return strings.TrimSpace(strings.ToLower(value)), nil
	case "endpoint":
		return strings.TrimSpace(strings.ToLower(value)), nil
	case "repository":
		return strings.TrimSpace(strings.ToLower(value)), nil
	case "cloud_resource":
		return strings.TrimSpace(strings.ToLower(value)), nil
	default:
		return "", ErrUnsupportedAssetKind
	}
}

// canonicalizeDomain canonicalizes a domain name.
func canonicalizeDomain(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("domain value is required")
	}
	domain := strings.ToLower(strings.TrimSuffix(value, "."))
	if len(domain) > 253 {
		return "", errors.New("domain exceeds 253 characters")
	}
	if strings.Contains(domain, "*") {
		return "", errors.New("wildcards are not accepted")
	}
	if strings.ContainsAny(domain, "/:@?# ") {
		return "", errors.New("domain contains invalid characters")
	}
	if net.ParseIP(domain) != nil {
		return "", errors.New("domain value is an IP address, not a domain")
	}
	if !isASCII(domain) {
		return "", errors.New("domain must be ASCII (use IDNA encoding for IDNs)")
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 1 {
		return "", errors.New("domain must contain at least one label")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid DNS label: hyphen at start or end")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') &&
				!(r >= '0' && r <= '9') && r != '-' {
				return "", errors.New("domain contains invalid characters")
			}
		}
	}
	return domain, nil
}

// canonicalizeIP canonicalizes an IP address.
func canonicalizeIP(value string) (string, error) {
	ip, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("invalid IP address: %w", err)
	}
	if ip.Zone() != "" {
		return "", errors.New("IPv6 zone identifiers are not accepted")
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() {
		return "", errors.New("unspecified or multicast IP addresses are not accepted")
	}
	return ip.String(), nil
}

// canonicalizeCIDR canonicalizes a CIDR network.
func canonicalizeCIDR(value string) (string, error) {
	_, network, err := net.ParseCIDR(value)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR: %w", err)
	}
	ones, bits := network.Mask.Size()
	if (bits == 32 && ones < 16) || (bits == 128 && ones < 48) {
		return "", errors.New("CIDR is too broad; IPv4 must be /16 or narrower and IPv6 must be /48 or narrower")
	}
	ip := network.IP
	if ip.IsUnspecified() || ip.IsMulticast() {
		return "", errors.New("unspecified or multicast CIDRs are not accepted")
	}
	return network.String(), nil
}

// canonicalizeURL canonicalizes an HTTPS URL.
func canonicalizeURL(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return "", errors.New("only HTTPS URLs are accepted")
	}
	if u.Opaque != "" || u.User != nil {
		return "", errors.New("URL with opaque data or embedded credentials is not accepted")
	}
	if u.Fragment != "" {
		return "", errors.New("URL fragments are not accepted")
	}
	if u.RawQuery != "" {
		return "", errors.New("URL query strings are not accepted")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("URL host is required")
	}
	// Canonicalize the host: IP or domain.
	var canonicalHost string
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		canonicalHost = ip.String()
		u.Host = canonicalHost
	} else {
		domain, err := canonicalizeDomain(host)
		if err != nil {
			return "", fmt.Errorf("invalid URL hostname: %w", err)
		}
		canonicalHost = domain
		u.Host = canonicalHost
	}
	// Preserve port if non-default.
	port := u.Port()
	if port != "" && port != "443" {
		u.Host = net.JoinHostPort(canonicalHost, port)
	} else {
		u.Host = canonicalHost
	}
	u.Path = strings.TrimSuffix(u.Path, "/") // normalize trailing slash
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}
