package adapters

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"somas3c-sentinel/internal/store"
)

func TestTargetInApprovedScope(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	ctx := context.Background()
	engagementID, err := s.CreateEngagement(ctx, "scope-test", store.EngagementInput{
		Name:    "Scope Test",
		Client:  "Local test fixture",
		Purpose: "Scope validation tests",
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	authID, err := s.AddAuthorization(ctx, "scope-test", store.AuthorizationInput{
		EngagementID:   engagementID,
		DocumentRef:    "fixture-only.txt",
		DocumentSHA256: strings.Repeat("c", 64),
		SignedBy:       "Test Owner",
		StartsAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveAuthorization(ctx, "scope-approver", authID); err != nil {
		t.Fatal(err)
	}

	scopeID, err := s.AddScopeAsset(ctx, "scope-test", store.ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "example.com",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "scope-approver", scopeID); err != nil {
		t.Fatal(err)
	}

	scopes, err := s.LoadApprovedScopesForEngagement(ctx, engagementID)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		target string
		want   bool
	}{
		{target: "example.com", want: true},
		{target: "https://example.com", want: true},
		{target: "http://example.com", want: false},
		{target: "https://other.com", want: false},
	}
	for _, tc := range cases {
		if got := targetInApprovedScope(tc.target, scopes); got != tc.want {
			t.Errorf("targetInApprovedScope(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}
