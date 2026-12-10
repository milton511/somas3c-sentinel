package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func newAuthorizationTimeFixture(t *testing.T) (*Store, string) {
	t.Helper()

	s := openTestStore(t)
	ctx := context.Background()

	engagementID, err := s.CreateEngagement(
		ctx,
		"authorization-time-test",
		EngagementInput{
			Name: "Authorization timestamp regression",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return s, engagementID
}

func addApprovedTimeTestAuthorization(
	t *testing.T,
	s *Store,
	engagementID string,
	startsAt time.Time,
	expiresAt time.Time,
) string {
	t.Helper()
	ctx := context.Background()

	id, err := s.AddAuthorization(
		ctx,
		"authorization-time-test",
		AuthorizationInput{
			EngagementID:   engagementID,
			DocumentRef:    "synthetic-test-fixture",
			DocumentSHA256: strings.Repeat("a", 64),
			SignedBy:       "Synthetic QA Fixture",
			StartsAt:       startsAt,
			ExpiresAt:      expiresAt,
		},
	)
	if err != nil {
		t.Fatalf("add authorization: %v", err)
	}

	if err := s.ApproveAuthorization(
		ctx, "synthetic-reviewer", id,
	); err != nil {
		t.Fatalf("approve authorization: %v", err)
	}

	return id
}

func TestAuthorizationAcceptsSameSecondStartTimestamp(t *testing.T) {
	s, engagementID := newAuthorizationTimeFixture(t)
	ctx := context.Background()

	now := time.Now().UTC()
	startsAt := now.Truncate(time.Second)
	expiresAt := now.Add(time.Hour)

	addApprovedTimeTestAuthorization(
		t, s, engagementID, startsAt, expiresAt,
	)

	_, err := s.AddScopeAsset(
		ctx,
		"authorization-time-test",
		ScopeInput{
			EngagementID: engagementID,
			Kind:         "domain",
			Value:        "same-second-test.invalid",
			Ports:        []int{443},
		},
	)
	if err != nil {
		t.Fatalf("valid same-second authorization rejected: %v", err)
	}
}

func TestAuthorizationRejectsFutureStart(t *testing.T) {
	s, engagementID := newAuthorizationTimeFixture(t)
	ctx := context.Background()

	now := time.Now().UTC()
	addApprovedTimeTestAuthorization(
		t, s, engagementID,
		now.Add(time.Hour),
		now.Add(2*time.Hour),
	)

	_, err := s.AddScopeAsset(
		ctx,
		"authorization-time-test",
		ScopeInput{
			EngagementID: engagementID,
			Kind:         "domain",
			Value:        "future-test.invalid",
			Ports:        []int{443},
		},
	)
	if err == nil {
		t.Fatal("future authorization incorrectly accepted")
	}
}

func TestAuthorizationRejectsExpiredApprovedRecord(t *testing.T) {
	s, engagementID := newAuthorizationTimeFixture(t)
	ctx := context.Background()

	now := time.Now().UTC()
	id := addApprovedTimeTestAuthorization(
		t, s, engagementID,
		now.Add(-time.Hour),
		now.Add(time.Hour),
	)

	_, err := s.db.ExecContext(ctx, `
                UPDATE authorizations
                SET starts_at = ?, expires_at = ?
                WHERE id = ?
        `,
		timestamp(now.Add(-3*time.Hour)),
		timestamp(now.Add(-2*time.Hour)),
		id,
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = s.AddScopeAsset(
		ctx,
		"authorization-time-test",
		ScopeInput{
			EngagementID: engagementID,
			Kind:         "domain",
			Value:        "expired-test.invalid",
			Ports:        []int{443},
		},
	)
	if err == nil {
		t.Fatal("expired authorization incorrectly accepted")
	}
}

func TestAuthorizationRejectsRevokedRecord(t *testing.T) {
	s, engagementID := newAuthorizationTimeFixture(t)
	ctx := context.Background()

	now := time.Now().UTC()
	id := addApprovedTimeTestAuthorization(
		t, s, engagementID,
		now.Add(-time.Hour),
		now.Add(time.Hour),
	)

	if err := s.RevokeAuthorization(
		ctx,
		"authorization-time-test",
		id,
		"synthetic revocation test",
	); err != nil {
		t.Fatal(err)
	}

	_, err := s.AddScopeAsset(
		ctx,
		"authorization-time-test",
		ScopeInput{
			EngagementID: engagementID,
			Kind:         "domain",
			Value:        "revoked-test.invalid",
			Ports:        []int{443},
		},
	)
	if err == nil {
		t.Fatal("revoked authorization incorrectly accepted")
	}
}

func TestAuthorizationSelectsLatestExpiryAmongActiveRecords(t *testing.T) {
	s, engagementID := newAuthorizationTimeFixture(t)
	ctx := context.Background()

	now := time.Now().UTC()

	activeExpiry := now.Add(time.Hour)
	futureExpiry := now.Add(4 * time.Hour)

	addApprovedTimeTestAuthorization(
		t, s, engagementID,
		now.Truncate(time.Second),
		activeExpiry,
	)

	addApprovedTimeTestAuthorization(
		t, s, engagementID,
		now.Add(2*time.Hour),
		futureExpiry,
	)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	expiry, active, err := activeAuthorizationExpiryTx(
		ctx, tx, engagementID, now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !active {
		t.Fatal("active authorization was not detected")
	}
	if !expiry.Equal(activeExpiry) {
		t.Fatalf(
			"selected expiry = %s, want %s",
			expiry,
			activeExpiry,
		)
	}
}
