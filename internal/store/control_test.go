package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func setupAuthorizedEngagement(t *testing.T, s *Store) (string, string) {
	t.Helper()
	ctx := context.Background()

	engagementID, err := s.CreateEngagement(ctx, "test-operator", EngagementInput{
		Name:    "Authorized test",
		Client:  "Internal lab",
		Purpose: "Control-plane tests",
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	authID, err := s.AddAuthorization(ctx, "test-operator", AuthorizationInput{
		EngagementID:   engagementID,
		DocumentRef:    "authorization.pdf",
		DocumentSHA256: strings.Repeat("a", 64),
		SignedBy:       "Test Owner",
		StartsAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ApproveAuthorization(ctx, "test-approver", authID); err != nil {
		t.Fatal(err)
	}
	return engagementID, authID
}

func TestEngagementAuthorizationAndScopeLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID, _ := setupAuthorizedEngagement(t, s)

	scopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "Example.COM.",
		Ports:        []int{443, 80},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err != nil {
		t.Fatal(err)
	}

	var status string
	if err := s.db.QueryRowContext(ctx,
		"SELECT status FROM scope_assets WHERE id = ?", scopeID,
	).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "approved" {
		t.Fatalf("scope status = %q, want approved", status)
	}

	var canonical string
	if err := s.db.QueryRowContext(ctx, `
		SELECT a.canonical_value
		FROM assets a
		JOIN scope_assets sa ON sa.asset_id = a.id
		WHERE sa.id = ?
	`, scopeID).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	if canonical != "example.com" {
		t.Fatalf("canonical domain = %q", canonical)
	}

	var ports int
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM scope_asset_ports WHERE scope_asset_id = ?",
		scopeID,
	).Scan(&ports); err != nil {
		t.Fatal(err)
	}
	if ports != 2 {
		t.Fatalf("port count = %d, want 2", ports)
	}

	count, err := s.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatalf("audit event count = %d, want 5", count)
	}
}

func TestScopeCannotBeAddedWithoutApprovedAuthorization(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID, err := s.CreateEngagement(ctx, "operator", EngagementInput{
		Name: "Pending engagement",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = s.AddScopeAsset(ctx, "operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "example.com",
		Ports:        []int{443},
	})
	if err == nil {
		t.Fatal("scope registration succeeded without approved authorization")
	}
}

func TestAuthorizationCannotBeApprovedAfterExpiry(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID, err := s.CreateEngagement(ctx, "operator", EngagementInput{
		Name: "Expired authorization test",
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	authID, err := s.AddAuthorization(ctx, "operator", AuthorizationInput{
		EngagementID:   engagementID,
		DocumentRef:    "expired.pdf",
		DocumentSHA256: strings.Repeat("b", 64),
		SignedBy:       "Owner",
		StartsAt:       now.Add(-2 * time.Hour),
		ExpiresAt:      now.Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ApproveAuthorization(ctx, "approver", authID); err == nil {
		t.Fatal("expired authorization was approved")
	}
}

func TestScopeValidationRejectsBroadCIDRAndWildcard(t *testing.T) {
	cases := []struct {
		kind  string
		value string
	}{
		{"cidr", "10.0.0.0/8"},
		{"cidr", "0.0.0.0/0"},
		{"domain", "*.example.com"},
		{"domain", "https://example.com"},
		{"ip", "239.1.1.1"},
	}
	for _, tc := range cases {
		if _, err := normalizeScope(tc.kind, tc.value); err == nil {
			t.Errorf("normalizeScope(%q, %q) unexpectedly succeeded", tc.kind, tc.value)
		}
	}
}

func TestAuditChainDetectsTampering(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateEngagement(ctx, "operator", EngagementInput{
		Name: "Audit integrity test",
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.db.Exec("DROP TRIGGER audit_no_update"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(
		"UPDATE audit_events SET details_json = '{\"tampered\":true}' WHERE sequence = 1",
	); err != nil {
		t.Fatal(err)
	}

	if _, err := s.VerifyAuditChain(ctx); err == nil {
		t.Fatal("tampered audit chain passed verification")
	}
}
