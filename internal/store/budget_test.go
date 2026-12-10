package store

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func createBudgetRunEnvironment(t *testing.T) (*Store, string, WorkerClaim) {
	t.Helper()

	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	if err := s.SetExecutionEnabled(ctx, "budget-test-operator", true); err != nil {
		t.Fatal(err)
	}

	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	claim, err := s.ClaimNextTask(
		ctx, "budget-worker", "passive", "test-1", time.Minute,
	)
	if err != nil {
		t.Fatalf("claim task %s: %v", taskID, err)
	}
	return s, engagementID, claim
}

func createTwoBudgetRuns(t *testing.T) (*Store, string, WorkerClaim, WorkerClaim) {
	t.Helper()

	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	if err := s.SetExecutionEnabled(ctx, "budget-test-operator", true); err != nil {
		t.Fatal(err)
	}

	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)

	taskID1 := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)
	taskID2, err := s.CreateTask(ctx, "budget-test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Second budget test task",
		Phase:           "recon",
		Priority:        60,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatalf("create second task: %v", err)
	}
	if err := s.QueueTask(ctx, "budget-test-operator", taskID2); err != nil {
		t.Fatalf("queue second task: %v", err)
	}

	claim1, err := s.ClaimNextTask(
		ctx, "budget-worker-1", "passive", "test-1", time.Minute,
	)
	if err != nil {
		t.Fatalf("claim first task %s: %v", taskID1, err)
	}

	claim2, err := s.ClaimNextTask(
		ctx, "budget-worker-2", "passive", "test-1", time.Minute,
	)
	if err != nil {
		t.Fatalf("claim second task %s: %v", taskID2, err)
	}

	return s, engagementID, claim1, claim2
}

func grantBudget(t *testing.T, s *Store, runID string, budget int) {
	t.Helper()
	ctx := context.Background()
	if err := s.GrantWorkerRunBudget(ctx, "budget-operator", runID, budget); err != nil {
		t.Fatalf("grant budget: %v", err)
	}
}

func setCap(t *testing.T, s *Store, engagementID string, cap int) {
	t.Helper()
	ctx := context.Background()
	if err := s.SetEngagementRequestBudgetCap(ctx, "budget-operator", engagementID, cap); err != nil {
		t.Fatalf("set cap: %v", err)
	}
}

func reserveBudget(t *testing.T, s *Store, claim WorkerClaim) {
	t.Helper()
	ctx := context.Background()
	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); err != nil {
		t.Fatalf("reserve budget: %v", err)
	}
}

func budgetStatus(t *testing.T, s *Store, runID string) BudgetGrantStatus {
	t.Helper()
	ctx := context.Background()
	status, err := s.GetWorkerRunBudgetStatus(ctx, runID)
	if err != nil {
		t.Fatalf("budget status: %v", err)
	}
	return status
}

func TestGrantAndReservationLifecycle(t *testing.T) {
	s, engagementID, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, engagementID, 5)
	grantBudget(t, s, claim.RunID, 3)

	status := budgetStatus(t, s, claim.RunID)
	if status.GrantedBudget != 3 {
		t.Fatalf("granted budget = %d, want 3", status.GrantedBudget)
	}
	if status.EffectiveLimit != 3 {
		t.Fatalf("effective limit = %d, want 3", status.EffectiveLimit)
	}
	if status.GrantStatus != "active" {
		t.Fatalf("grant status = %q, want active", status.GrantStatus)
	}
	if status.RemainingRequests != 3 {
		t.Fatalf("remaining = %d, want 3", status.RemainingRequests)
	}

	reserveBudget(t, s, claim)
	reserveBudget(t, s, claim)

	status = budgetStatus(t, s, claim.RunID)
	if status.RequestsConsumed != 2 {
		t.Fatalf("consumed = %d, want 2", status.RequestsConsumed)
	}
	if status.RemainingRequests != 1 {
		t.Fatalf("remaining = %d, want 1", status.RemainingRequests)
	}

	// Third reservation exhausts the budget.
	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); err != nil {
		t.Fatalf("third reserve: %v", err)
	}
	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("fourth reserve error = %v, want budget exhausted", err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestRevocationBlocksFurtherReservations(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 5)
	grantBudget(t, s, claim.RunID, 2)

	reserveBudget(t, s, claim)
	status := budgetStatus(t, s, claim.RunID)
	if status.RequestsConsumed != 1 {
		t.Fatalf("consumed = %d, want 1", status.RequestsConsumed)
	}

	if err := s.RevokeWorkerRunBudget(
		ctx, "budget-operator", claim.RunID, "synthetic revocation test",
	); err != nil {
		t.Fatalf("revoke budget: %v", err)
	}

	status = budgetStatus(t, s, claim.RunID)
	if status.GrantStatus != "revoked" {
		t.Fatalf("grant status = %q, want revoked", status.GrantStatus)
	}
	if status.EffectiveLimit != status.RequestsConsumed {
		t.Fatalf("effective limit = %d, want consumed %d", status.EffectiveLimit, status.RequestsConsumed)
	}
	if status.RemainingRequests != 0 {
		t.Fatalf("remaining = %d, want 0 after revocation", status.RemainingRequests)
	}

	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("reserve after revocation error = %v, want budget exhausted", err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestCompetingGrantsAgainstCap(t *testing.T) {
	first, engagementID, claim1, claim2 := createTwoBudgetRuns(t)
	ctx := context.Background()

	second := openSecondTestStore(t, first)

	setCap(t, first, engagementID, 1)
	grantBudget(t, first, claim1.RunID, 1)

	// A competing grant on a second run would push cumulative allocation
	// (2) over the cap (1) and must be rejected.
	if err := second.GrantWorkerRunBudget(
		ctx, "competing-operator", claim2.RunID, 1,
	); !errors.Is(err, ErrBudgetExceedsCap) {
		t.Fatalf("competing grant error = %v, want budget exceeds cap", err)
	}

	status := budgetStatus(t, first, claim2.RunID)
	if status.GrantStatus != "none" {
		t.Fatalf("unexpected grant on competing run: %q", status.GrantStatus)
	}

	if _, err := first.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestGrantOnceEnforcement(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 5)
	grantBudget(t, s, claim.RunID, 1)

	if err := s.GrantWorkerRunBudget(ctx, "budget-operator", claim.RunID, 1); !errors.Is(err, ErrBudgetGrantExists) {
		t.Fatalf("second grant error = %v, want grant exists", err)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.EffectiveLimit != 1 {
		t.Fatalf("effective limit changed = %d, want 1", status.EffectiveLimit)
	}
	if status.GrantedBudget != 1 {
		t.Fatalf("granted budget changed = %d, want 1", status.GrantedBudget)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestCapBelowCumulativeRejected(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 5)
	grantBudget(t, s, claim.RunID, 3)

	status := budgetStatus(t, s, claim.RunID)
	if status.CumulativeAllocation != 3 {
		t.Fatalf("cumulative = %d, want 3", status.CumulativeAllocation)
	}

	if err := s.SetEngagementRequestBudgetCap(
		ctx, "budget-operator", claim.EngagementID, 2,
	); !errors.Is(err, ErrBudgetCapBelowAllocation) {
		t.Fatalf("cap reduction error = %v, want cap below allocation", err)
	}

	status = budgetStatus(t, s, claim.RunID)
	if status.EngagementCap != 5 {
		t.Fatalf("cap changed = %d, want 5", status.EngagementCap)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestReservationRacesBudgetRevocation(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 4)
	grantBudget(t, s, claim.RunID, 2)

	second := openSecondTestStore(t, s)

	const attempts = 6
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0

	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.reserveWorkerRequest(
				ctx, claim.WorkerID, claim.RunID,
				claim.LeaseToken, claim.EngagementID,
			); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}

	time.Sleep(50 * time.Millisecond)
	revokeErr := second.RevokeWorkerRunBudget(
		ctx, "competing-operator", claim.RunID, "racing revocation test",
	)
	if revokeErr != nil && !errors.Is(revokeErr, ErrNoActiveBudgetGrant) {
		t.Fatalf("revoke during race: %v", revokeErr)
	}
	wg.Wait()

	var used int
	if err := s.db.QueryRowContext(ctx, `
		SELECT requests_used FROM worker_runs WHERE id = ?
	`, claim.RunID).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if used != successes {
		t.Fatalf("requests_used = %d, successes = %d; inconsistent", used, successes)
	}
	if used > 2 {
		t.Fatalf("budget overspent: used = %d, granted = 2", used)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.EffectiveLimit != used {
		t.Fatalf("effective limit = %d, want consumed %d", status.EffectiveLimit, used)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestReservationRacesKillSwitch(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 4)
	grantBudget(t, s, claim.RunID, 2)

	second := openSecondTestStore(t, s)

	if err := second.ActivateKillSwitch(
		ctx, "competing-operator", "racing kill switch test",
	); err != nil {
		t.Fatal(err)
	}

	// The kill switch cancels active worker runs atomically, so the run is no
	// longer claimable and the reservation is rejected.
	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRunInactive) {
		t.Fatalf("reserve during kill switch error = %v, want worker run inactive", err)
	}

	var runStatus string
	if err := s.db.QueryRowContext(ctx, `
		SELECT status FROM worker_runs WHERE id = ?
	`, claim.RunID).Scan(&runStatus); err != nil {
		t.Fatal(err)
	}
	if runStatus != "cancel_requested" {
		t.Fatalf("run status = %q, want cancel_requested", runStatus)
	}

	control, err := s.GetExecutionControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !control.KillSwitchActive {
		t.Fatal("kill switch not active")
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestReservationRacesEngagementPause(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 4)
	grantBudget(t, s, claim.RunID, 2)

	reserveBudget(t, s, claim)

	second := openSecondTestStore(t, s)
	if err := second.PauseEngagement(ctx, "competing-operator", claim.EngagementID); err != nil {
		t.Fatal(err)
	}

	// The reservation succeeds (budget is available) but the final gate must
	// reject the dial because the engagement is no longer active.
	addr, err := netip.ParseAddr("1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	port := 443
	dialCalled := false
	_, gateErr := s.dialWithPolicyGate(
		ctx,
		DialPlan{
			EngagementID: claim.EngagementID,
			URL:          "https://example.com/",
			Hostname:     "example.com",
			TLSName:      "example.com",
			Port:         uint16(port),
			Addresses:    []string{"1.1.1.1"},
			ValidUntil:   time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		},
		"example.com", port, addr, nil, "tcp",
		net.JoinHostPort("1.1.1.1", strconv.Itoa(port)),
		func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("must not dial a paused engagement")
		},
	)
	if dialCalled {
		t.Fatal("dial reached a paused engagement")
	}
	if gateErr == nil {
		t.Fatal("expected gate rejection for paused engagement")
	}
	if !strings.Contains(gateErr.Error(), "engagement is no longer active") {
		t.Fatalf("gate error = %v, want engagement not active", gateErr)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestCumulativeAccountingAfterRevocation(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 5)
	grantBudget(t, s, claim.RunID, 3)

	if err := s.RevokeWorkerRunBudget(
		ctx, "budget-operator", claim.RunID, "cumulative revocation test",
	); err != nil {
		t.Fatal(err)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.CumulativeAllocation != 3 {
		t.Fatalf("cumulative after revocation = %d, want 3", status.CumulativeAllocation)
	}
	if status.EngagementCap != 5 {
		t.Fatalf("cap = %d, want 5", status.EngagementCap)
	}

	if err := s.SetEngagementRequestBudgetCap(
		ctx, "budget-operator", claim.EngagementID, 2,
	); !errors.Is(err, ErrBudgetCapBelowAllocation) {
		t.Fatalf("cap below cumulative error = %v, want cap below allocation", err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestCumulativeAccountingAfterCompletionAndExpiry(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 5)
	grantBudget(t, s, claim.RunID, 2)

	// Transition the run to running before completion.
	if _, err := s.HeartbeatWorker(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, time.Minute,
	); err != nil {
		t.Fatal(err)
	}

	// Completion must not restore engagement allocation.
	if err := s.CompleteWorkerRun(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, "completed for accounting test",
	); err != nil {
		t.Fatal(err)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.CumulativeAllocation != 2 {
		t.Fatalf("cumulative after completion = %d, want 2", status.CumulativeAllocation)
	}

	if err := s.SetEngagementRequestBudgetCap(
		ctx, "budget-operator", claim.EngagementID, 1,
	); !errors.Is(err, ErrBudgetCapBelowAllocation) {
		t.Fatalf("cap below cumulative error = %v, want cap below allocation", err)
	}

	// Expired lease via recovery must not restore allocation either.
	nowText := timestamp(time.Now().UTC().Add(-time.Hour))
	if _, err := s.db.ExecContext(ctx, `
		UPDATE worker_runs
		SET lease_expires_at = ?
		WHERE id = ?
	`, nowText, claim.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecoverExpiredWorkerRuns(ctx, "budget-operator"); err != nil {
		t.Fatal(err)
	}

	status = budgetStatus(t, s, claim.RunID)
	if status.CumulativeAllocation != 2 {
		t.Fatalf("cumulative after expiry = %d, want 2", status.CumulativeAllocation)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestFailedGrantTransactionLeavesNoPartialState(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 1)
	grantBudget(t, s, claim.RunID, 1)

	// A second grant to the same run must fail with no partial state.
	if err := s.GrantWorkerRunBudget(ctx, "budget-operator", claim.RunID, 1); !errors.Is(err, ErrBudgetGrantExists) {
		t.Fatalf("duplicate grant error = %v, want grant exists", err)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.EffectiveLimit != 1 {
		t.Fatalf("effective limit = %d, want 1", status.EffectiveLimit)
	}
	if status.GrantedBudget != 1 {
		t.Fatalf("granted budget = %d, want 1", status.GrantedBudget)
	}

	var grantCount int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM budget_grants WHERE worker_run_id = ?
	`, claim.RunID).Scan(&grantCount); err != nil {
		t.Fatal(err)
	}
	if grantCount != 1 {
		t.Fatalf("grant rows = %d, want 1", grantCount)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestBudgetStatusExcludesLeaseToken(t *testing.T) {
	s, _, claim := createBudgetRunEnvironment(t)
	ctx := context.Background()

	setCap(t, s, claim.EngagementID, 4)
	grantBudget(t, s, claim.RunID, 2)

	status := budgetStatus(t, s, claim.RunID)
	if status.RunID != claim.RunID {
		t.Fatalf("run ID = %q, want %q", status.RunID, claim.RunID)
	}
	if strings.Contains(status.GrantID, claim.LeaseToken) {
		t.Fatal("status must not leak lease token material")
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}
