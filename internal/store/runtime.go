package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type IPResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

// DialPlan is a short-lived preflight result. It is NOT a network
// authorization token. A future dialer must recheck policy immediately
// before connecting and use only these pinned addresses.
type DialPlan struct {
	EngagementID string   `json:"engagement_id"`
	URL          string   `json:"url"`
	Hostname     string   `json:"hostname"`
	TLSName      string   `json:"tls_name"`
	Port         uint16   `json:"port"`
	Addresses    []string `json:"pinned_addresses"`
	AuthorizedAt string   `json:"authorized_at"`
	ValidUntil   string   `json:"valid_until"`
}

type approvedScope struct {
	kind  string
	value string
	ports map[int]struct{}
}

func (s *Store) ActivateEngagement(
	ctx context.Context,
	actor, engagementID string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var status string
	if err := tx.QueryRowContext(ctx,
		"SELECT status FROM engagements WHERE id = ?",
		engagementID,
	).Scan(&status); err != nil {
		return fmt.Errorf("engagement not found: %w", err)
	}
	if status != "draft" && status != "paused" {
		return fmt.Errorf("cannot activate an engagement in status %q", status)
	}

	active, err := authorizationActiveTx(ctx, tx, engagementID, time.Now())
	if err != nil {
		return err
	}
	if !active {
		return errors.New("activation requires a currently valid approved authorization")
	}

	var approvedScopeCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM scope_assets
		WHERE engagement_id = ? AND status = 'approved'
	`, engagementID).Scan(&approvedScopeCount); err != nil {
		return err
	}
	if approvedScopeCount == 0 {
		return errors.New("activation requires at least one separately approved scope asset")
	}

	now := timestamp(time.Now())
	if _, err := tx.ExecContext(ctx,
		"UPDATE engagements SET status = 'active', updated_at = ? WHERE id = ?",
		now, engagementID,
	); err != nil {
		return err
	}

	if err := appendAuditTx(ctx, tx, engagementID, "", "operator", actor,
		"engagement.activate", "engagement", engagementID, "active",
		map[string]any{"previous_status": status}); err != nil {
		return err
	}

	return tx.Commit()
}

func (s *Store) PauseEngagement(
	ctx context.Context,
	actor, engagementID string,
) error {
	return s.changeEngagementStatus(ctx, actor, engagementID, "paused")
}

func (s *Store) CloseEngagement(
	ctx context.Context,
	actor, engagementID string,
) error {
	return s.changeEngagementStatus(ctx, actor, engagementID, "closed")
}

func (s *Store) changeEngagementStatus(
	ctx context.Context,
	actor, engagementID, targetStatus string,
) error {
	if err := requireText("actor", actor); err != nil {
		return err
	}

	tx, err := s.beginPolicyMutationTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var current string
	if err := tx.QueryRowContext(ctx,
		"SELECT status FROM engagements WHERE id = ?",
		engagementID,
	).Scan(&current); err != nil {
		return fmt.Errorf("engagement not found: %w", err)
	}

	switch targetStatus {
	case "paused":
		if current != "active" {
			return fmt.Errorf("only active engagements can be paused; current status is %q", current)
		}
	case "closed":
		if current == "closed" {
			return errors.New("engagement is already closed")
		}
	default:
		return errors.New("unsupported engagement status transition")
	}

	now := timestamp(time.Now())
	if _, err := tx.ExecContext(ctx,
		"UPDATE engagements SET status = ?, updated_at = ? WHERE id = ?",
		targetStatus, now, engagementID,
	); err != nil {
		return err
	}

	action := "engagement." + targetStatus
	if err := appendAuditTx(ctx, tx, engagementID, "", "operator", actor,
		action, "engagement", engagementID, targetStatus,
		map[string]any{"previous_status": current}); err != nil {
		return err
	}

	return tx.Commit()
}

func loadApprovedScopes(
	ctx context.Context,
	tx *sql.Tx,
	engagementID string,
) ([]approvedScope, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT a.kind, a.canonical_value, p.port
		FROM scope_assets sa
		JOIN assets a ON a.id = sa.asset_id
		JOIN scope_asset_ports p ON p.scope_asset_id = sa.id
		WHERE sa.engagement_id = ?
		  AND sa.status = 'approved'
		ORDER BY a.kind, a.canonical_value, p.port
	`, engagementID)
	if err != nil {
		return nil, fmt.Errorf("load approved scope: %w", err)
	}
	defer rows.Close()

	byKey := make(map[string]*approvedScope)
	for rows.Next() {
		var kind, value string
		var port int
		if err := rows.Scan(&kind, &value, &port); err != nil {
			return nil, err
		}

		key := kind + "\x00" + value
		scope := byKey[key]
		if scope == nil {
			scope = &approvedScope{
				kind: kind, value: value,
				ports: make(map[int]struct{}),
			}
			byKey[key] = scope
		}
		scope.ports[port] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	result := make([]approvedScope, 0, len(byKey))
	for _, scope := range byKey {
		result = append(result, *scope)
	}
	return result, nil
}

func scopeHasPort(scope approvedScope, port int) bool {
	_, ok := scope.ports[port]
	return ok
}

func domainScopeApproved(scopes []approvedScope, domain string, port int) bool {
	for _, scope := range scopes {
		if scope.kind == "domain" &&
			scope.value == domain &&
			scopeHasPort(scope, port) {
			return true
		}
	}
	return false
}

func ipScopeApproved(scopes []approvedScope, ip netip.Addr, port int) bool {
	ip = ip.Unmap()
	for _, scope := range scopes {
		if !scopeHasPort(scope, port) {
			continue
		}
		switch scope.kind {
		case "ip":
			allowed, err := netip.ParseAddr(scope.value)
			if err == nil && allowed.Unmap() == ip {
				return true
			}
		case "cidr":
			prefix, err := netip.ParsePrefix(scope.value)
			if err == nil && prefix.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func hardBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()

	if ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsUnspecified() || !ip.IsGlobalUnicast() {
		return true
	}

	// Special-purpose and documentation ranges are not valid network targets.
	blocked := []string{
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		"64:ff9b:1::/48",
		"100::/64",
		"2001:2::/48",
		"2001:10::/28",
		"2001:db8::/32",
		"64:ff9b::/96",
		"100:0:0:1::/64",
		"2001::/23",
		"2002::/16",
		"3fff::/20",
		"5f00::/16",
		"255.255.255.255/32",
	}
	for _, raw := range blocked {
		prefix, err := netip.ParsePrefix(raw)
		if err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// addressBlocked reports whether an address is hard-blocked from network
// execution. Loopback addresses are blocked in production, but integration
// tests may opt in through Store.testOnlyAllowLoopback so the real policy
// gate and HTTP pipeline can be exercised against a local synthetic target
// without weakening production restrictions.
func (s *Store) addressBlocked(ip netip.Addr) bool {
	if hardBlockedIP(ip) {
		if ip.IsLoopback() && s.testOnlyAllowLoopback {
			return false
		}
		return true
	}
	return false
}

func parseHTTPSURL(raw string) (*url.URL, string, int, netip.Addr, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, "", 0, netip.Addr{}, errors.New("target URL is required")
	}
	if strings.Contains(raw, "#") {
		return nil, "", 0, netip.Addr{}, errors.New("URL fragments are not accepted")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", 0, netip.Addr{}, fmt.Errorf("parse target URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, "", 0, netip.Addr{}, errors.New("only HTTPS targets are accepted by the runtime guard")
	}
	if u.Opaque != "" || u.Host == "" || u.User != nil {
		return nil, "", 0, netip.Addr{}, errors.New("invalid target URL or embedded credentials")
	}

	host := u.Hostname()
	if host == "" {
		return nil, "", 0, netip.Addr{}, errors.New("target hostname is missing")
	}

	port := 443
	if rawPort := u.Port(); rawPort != "" {
		port, err = strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 {
			return nil, "", 0, netip.Addr{}, errors.New("invalid TCP port")
		}
	}

	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if ip.Zone() != "" {
			return nil, "", 0, netip.Addr{}, errors.New("IPv6 zone identifiers are not accepted")
		}
		return u, ip.String(), port, ip.Unmap(), nil
	}

	domain, err := normalizeScope("domain", host)
	if err != nil {
		return nil, "", 0, netip.Addr{}, fmt.Errorf("invalid target hostname: %w", err)
	}
	return u, domain, port, netip.Addr{}, nil
}

// AuthorizeURL validates an HTTPS URL against the current engagement,
// authorization, approved exact hostname/IP scope and permitted TCP port.
// It resolves DNS and returns pinned addresses, but never connects.
func (s *Store) AuthorizeURL(
	ctx context.Context,
	engagementID, rawURL string,
	resolver IPResolver,
) (DialPlan, error) {
	var empty DialPlan

	if err := requireText("engagement ID", engagementID); err != nil {
		return empty, err
	}

	u, host, port, literalIP, err := parseHTTPSURL(rawURL)
	if err != nil {
		return empty, err
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return empty, err
	}

	var status string
	if err := tx.QueryRowContext(ctx,
		"SELECT status FROM engagements WHERE id = ?",
		engagementID,
	).Scan(&status); err != nil {
		_ = tx.Rollback()
		return empty, fmt.Errorf("engagement not found: %w", err)
	}
	if status != "active" {
		_ = tx.Rollback()
		return empty, fmt.Errorf("engagement is not active; current status is %q", status)
	}

	now := time.Now().UTC()
	expiryTime, active, err := activeAuthorizationExpiryTx(
		ctx, tx, engagementID, now,
	)
	if err != nil {
		_ = tx.Rollback()
		return empty, fmt.Errorf("validate authorization window: %w", err)
	}
	if !active {
		_ = tx.Rollback()
		return empty, errors.New("no currently valid approved authorization exists")
	}

	// Keep the downstream runtime representation unchanged.
	authExpiry := timestamp(expiryTime)

	scopes, err := loadApprovedScopes(ctx, tx, engagementID)
	if err != nil {
		_ = tx.Rollback()
		return empty, err
	}
	if err := tx.Commit(); err != nil {
		return empty, err
	}

	if literalIP.IsValid() {
		if !ipScopeApproved(scopes, literalIP, port) {
			return empty, fmt.Errorf("IP target %s and TCP port %d are not explicitly approved", literalIP, port)
		}
	} else if !domainScopeApproved(scopes, host, port) {
		return empty, fmt.Errorf("exact hostname %s and TCP port %d are not approved", host, port)
	}

	addresses := make([]netip.Addr, 0, 4)
	if literalIP.IsValid() {
		addresses = append(addresses, literalIP)
	} else {
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		resolved, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return empty, fmt.Errorf("DNS resolution failed: %w", err)
		}
		if len(resolved) == 0 || len(resolved) > 32 {
			return empty, errors.New("DNS returned no addresses or too many addresses")
		}

		seen := make(map[netip.Addr]struct{})
		for _, item := range resolved {
			if item.Zone != "" {
				return empty, errors.New("DNS returned a scoped IPv6 address")
			}
			ip, ok := netip.AddrFromSlice(item.IP)
			if !ok {
				return empty, errors.New("DNS returned an invalid IP address")
			}
			ip = ip.Unmap()
			if _, exists := seen[ip]; exists {
				continue
			}
			seen[ip] = struct{}{}
			addresses = append(addresses, ip)
		}
	}

	if len(addresses) == 0 {
		return empty, errors.New("target has no usable resolved addresses")
	}

	for _, ip := range addresses {
		if s.addressBlocked(ip) {
			return empty, fmt.Errorf("DNS or target address %s is in a blocked network range", ip)
		}
		if ip.IsPrivate() && !ipScopeApproved(scopes, ip, port) {
			return empty, fmt.Errorf(
				"private address %s requires its own separately approved IP or CIDR scope on TCP port %d",
				ip, port,
			)
		}
	}

	sort.Slice(addresses, func(i, j int) bool {
		return addresses[i].Compare(addresses[j]) < 0
	})

	expiry, err := time.Parse(time.RFC3339Nano, authExpiry)
	if err != nil {
		return empty, fmt.Errorf("invalid authorization expiry: %w", err)
	}
	planExpiry := now.Add(10 * time.Second)
	if expiry.Before(planExpiry) {
		planExpiry = expiry
	}

	pinned := make([]string, 0, len(addresses))
	for _, ip := range addresses {
		pinned = append(pinned, ip.String())
	}

	tlsName := host
	if literalIP.IsValid() {
		tlsName = ""
	}

	return DialPlan{
		EngagementID: engagementID,
		URL:          u.String(),
		Hostname:     host,
		TLSName:      tlsName,
		Port:         uint16(port),
		Addresses:    pinned,
		AuthorizedAt: timestamp(now),
		ValidUntil:   timestamp(planExpiry),
	}, nil
}

// ApprovedScope is the exported view of an approved scope entry, for use by
// packages outside internal/store (adapters, CLI).
type ApprovedScope = approvedScope

// Kind returns the scope entry kind ("domain", "ip", or "cidr").
func (s approvedScope) Kind() string { return s.kind }

// Value returns the canonical scope value (hostname, IP, or CIDR).
func (s approvedScope) Value() string { return s.value }

// Ports returns the approved TCP ports for this scope entry.
func (s approvedScope) Ports() []int {
	out := make([]int, 0, len(s.ports))
	for p := range s.ports {
		out = append(out, p)
	}
	return out
}
