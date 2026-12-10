package store

import (
	"context"
	"testing"
)

func provenanceActionsForScope(t *testing.T, s *Store, scopeID string) []string {
	t.Helper()

	rows, err := s.db.QueryContext(context.Background(), `
		SELECT action FROM asset_provenance
		WHERE scope_asset_id = ?
		ORDER BY created_at, id
	`, scopeID)
	if err != nil {
		t.Fatalf("read provenance actions: %v", err)
	}
	defer rows.Close()

	var actions []string
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			t.Fatalf("scan provenance action: %v", err)
		}
		actions = append(actions, action)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate provenance actions: %v", err)
	}
	return actions
}

func scopePortCount(t *testing.T, s *Store, scopeID string) int {
	t.Helper()

	var count int
	if err := s.db.QueryRowContext(context.Background(), `
		SELECT COUNT(*) FROM scope_asset_ports WHERE scope_asset_id = ?
	`, scopeID).Scan(&count); err != nil {
		t.Fatalf("count scope ports: %v", err)
	}
	return count
}

func auditActionCount(t *testing.T, s *Store, action string) int {
	t.Helper()

	var count int
	if err := s.db.QueryRowContext(context.Background(), `
		SELECT COUNT(*) FROM audit_events WHERE action = ?
	`, action).Scan(&count); err != nil {
		t.Fatalf("count audit action %s: %v", action, err)
	}
	return count
}

func TestRegisterAssetForEngagementIsIdempotent(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID, _ := setupAuthorizedEngagement(t, s)

	input := AssetInput{Kind: "domain", Value: "Example.COM."}

	first, err := s.RegisterAssetForEngagement(ctx, "test-operator", engagementID, input)
	if err != nil {
		t.Fatalf("first registration: %v", err)
	}
	if !first.AssetCreated || !first.ScopeAssociationCreated {
		t.Fatalf("first registration flags = asset:%v scope:%v, want both true",
			first.AssetCreated, first.ScopeAssociationCreated)
	}
	if first.ScopeStatus != "pending" {
		t.Fatalf("first scope status = %q, want pending", first.ScopeStatus)
	}
	if ports := scopePortCount(t, s, first.ScopeAssetID); ports != 0 {
		t.Fatalf("registration created %d scope ports, want 0", ports)
	}

	second, err := s.RegisterAssetForEngagement(ctx, "test-operator", engagementID, input)
	if err != nil {
		t.Fatalf("second registration: %v", err)
	}
	if second.AssetID != first.AssetID || second.ScopeAssetID != first.ScopeAssetID {
		t.Fatalf("second registration identities = %s/%s, want %s/%s",
			second.AssetID, second.ScopeAssetID, first.AssetID, first.ScopeAssetID)
	}
	if second.AssetCreated || second.ScopeAssociationCreated {
		t.Fatalf("second registration recreated records: asset:%v scope:%v",
			second.AssetCreated, second.ScopeAssociationCreated)
	}
	if second.ScopeStatus != "pending" {
		t.Fatalf("second scope status = %q, want pending", second.ScopeStatus)
	}

	if actions := provenanceActionsForScope(t, s, first.ScopeAssetID); len(actions) != 1 ||
		actions[0] != "registered" {
		t.Fatalf("provenance actions = %v, want [registered] exactly once", actions)
	}
	if count := auditActionCount(t, s, "asset.register"); count != 1 {
		t.Fatalf("asset.register audit events = %d, want 1", count)
	}
}

func TestRegisterAssetDoesNotExpandOrGrantScopePorts(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID, _ := setupAuthorizedEngagement(t, s)

	scopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "example.com",
		Ports:        []int{443, 8443},
	})
	if err != nil {
		t.Fatalf("add scope asset: %v", err)
	}
	if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err != nil {
		t.Fatalf("approve scope asset: %v", err)
	}

	beforeProvenance := provenanceActionsForScope(t, s, scopeID)
	beforeAudit := auditActionCount(t, s, "asset.register")

	result, err := s.RegisterAssetForEngagement(ctx, "test-operator", engagementID, AssetInput{
		Kind:  "domain",
		Value: "example.com",
	})
	if err != nil {
		t.Fatalf("re-register approved asset: %v", err)
	}
	if result.ScopeAssetID != scopeID {
		t.Fatalf("scope association = %s, want existing %s", result.ScopeAssetID, scopeID)
	}
	if result.ScopeStatus != "approved" {
		t.Fatalf("scope status = %q, want approved preserved", result.ScopeStatus)
	}
	if result.ScopeAssociationCreated {
		t.Fatal("re-registration reported a new scope association")
	}
	if ports := scopePortCount(t, s, scopeID); ports != 2 {
		t.Fatalf("scope ports = %d, want unchanged 2", ports)
	}

	afterProvenance := provenanceActionsForScope(t, s, scopeID)
	if len(afterProvenance) != len(beforeProvenance) {
		t.Fatalf("provenance grew from %v to %v on idempotent registration",
			beforeProvenance, afterProvenance)
	}
	if after := auditActionCount(t, s, "asset.register"); after != beforeAudit {
		t.Fatalf("asset.register audit events = %d, want unchanged %d", after, beforeAudit)
	}
}

func TestRegisterAssetPreservesRevokedAndRejectedAssociations(t *testing.T) {
	t.Run("revoked", func(t *testing.T) {
		s := openTestStore(t)
		ctx := context.Background()
		engagementID, _ := setupAuthorizedEngagement(t, s)

		scopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
			EngagementID: engagementID,
			Kind:         "domain",
			Value:        "revoked.example.com",
			Ports:        []int{443},
		})
		if err != nil {
			t.Fatalf("add scope asset: %v", err)
		}
		if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err != nil {
			t.Fatalf("approve scope asset: %v", err)
		}
		if err := s.RevokeScopeAsset(ctx, "test-operator", scopeID, "test revocation"); err != nil {
			t.Fatalf("revoke scope asset: %v", err)
		}

		before := provenanceActionsForScope(t, s, scopeID)
		result, err := s.RegisterAssetForEngagement(ctx, "test-operator", engagementID, AssetInput{
			Kind:  "domain",
			Value: "revoked.example.com",
		})
		if err != nil {
			t.Fatalf("re-register revoked asset: %v", err)
		}
		if result.ScopeStatus != "revoked" {
			t.Fatalf("scope status = %q, want revoked preserved", result.ScopeStatus)
		}
		if after := provenanceActionsForScope(t, s, scopeID); len(after) != len(before) {
			t.Fatalf("provenance changed on idempotent registration: %v -> %v", before, after)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		s := openTestStore(t)
		ctx := context.Background()
		engagementID, _ := setupAuthorizedEngagement(t, s)

		scopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
			EngagementID: engagementID,
			Kind:         "domain",
			Value:        "rejected.example.com",
			Ports:        []int{443},
		})
		if err != nil {
			t.Fatalf("add scope asset: %v", err)
		}

		// There is no rejection lifecycle API yet; simulate a pre-existing
		// rejected association directly to prove registration preserves it.
		if _, err := s.db.ExecContext(ctx,
			"UPDATE scope_assets SET status = 'rejected' WHERE id = ?", scopeID,
		); err != nil {
			t.Fatalf("mark scope rejected: %v", err)
		}

		before := provenanceActionsForScope(t, s, scopeID)
		result, err := s.RegisterAssetForEngagement(ctx, "test-operator", engagementID, AssetInput{
			Kind:  "domain",
			Value: "rejected.example.com",
		})
		if err != nil {
			t.Fatalf("re-register rejected asset: %v", err)
		}
		if result.ScopeStatus != "rejected" {
			t.Fatalf("scope status = %q, want rejected preserved", result.ScopeStatus)
		}
		if after := provenanceActionsForScope(t, s, scopeID); len(after) != len(before) {
			t.Fatalf("provenance changed on idempotent registration: %v -> %v", before, after)
		}
	})
}

func TestScopeLifecycleProvenanceUsesSupportedActions(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID, _ := setupAuthorizedEngagement(t, s)

	scopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "lifecycle.example.com",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatalf("add scope asset: %v", err)
	}

	want := []string{"registered"}
	if actions := provenanceActionsForScope(t, s, scopeID); !equalStrings(actions, want) {
		t.Fatalf("provenance after add = %v, want %v", actions, want)
	}

	if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err != nil {
		t.Fatalf("approve scope asset: %v", err)
	}
	want = append(want, "approved")
	if actions := provenanceActionsForScope(t, s, scopeID); !equalStrings(actions, want) {
		t.Fatalf("provenance after approve = %v, want %v", actions, want)
	}

	// A rejected approval must not append provenance.
	if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err == nil {
		t.Fatal("second approval unexpectedly succeeded")
	}
	if actions := provenanceActionsForScope(t, s, scopeID); !equalStrings(actions, want) {
		t.Fatalf("provenance changed after rejected approval: %v, want %v", actions, want)
	}

	if err := s.RevokeScopeAsset(ctx, "test-operator", scopeID, "lifecycle test"); err != nil {
		t.Fatalf("revoke scope asset: %v", err)
	}
	want = append(want, "revoked")
	if actions := provenanceActionsForScope(t, s, scopeID); !equalStrings(actions, want) {
		t.Fatalf("provenance after revoke = %v, want %v", actions, want)
	}

	// A rejected revocation must not append provenance.
	if err := s.RevokeScopeAsset(ctx, "test-operator", scopeID, "second revocation"); err == nil {
		t.Fatal("second revocation unexpectedly succeeded")
	}
	if actions := provenanceActionsForScope(t, s, scopeID); !equalStrings(actions, want) {
		t.Fatalf("provenance changed after rejected revocation: %v, want %v", actions, want)
	}
}

func TestAssetProvenanceIsAppendOnly(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID, _ := setupAuthorizedEngagement(t, s)

	result, err := s.RegisterAssetForEngagement(ctx, "test-operator", engagementID, AssetInput{
		Kind:  "domain",
		Value: "append-only.example.com",
	})
	if err != nil {
		t.Fatalf("register asset: %v", err)
	}

	var provenanceID string
	if err := s.db.QueryRowContext(ctx, `
		SELECT id FROM asset_provenance WHERE scope_asset_id = ?
	`, result.ScopeAssetID).Scan(&provenanceID); err != nil {
		t.Fatalf("read provenance id: %v", err)
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE asset_provenance SET action = 'approved' WHERE id = ?", provenanceID,
	); err == nil {
		t.Fatal("asset provenance UPDATE unexpectedly succeeded")
	}
	if _, err := s.db.ExecContext(ctx,
		"DELETE FROM asset_provenance WHERE id = ?", provenanceID,
	); err == nil {
		t.Fatal("asset provenance DELETE unexpectedly succeeded")
	}
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
