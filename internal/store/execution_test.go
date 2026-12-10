package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func createQueuedExecutionTask(
	t *testing.T,
	s *Store,
	engagementID string,
	authID string,
	scopeID string,
) string {
	t.Helper()

	ctx := context.Background()

	taskID, err := s.CreateTask(ctx, "execution-test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Database-only scheduler test",
		Phase:           "recon",
		Priority:        60,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	if err := s.QueueTask(ctx, "execution-test-operator", taskID); err != nil {
		t.Fatalf("queue task: %v", err)
	}
	return taskID
}

func TestExecutionDisabledByDefaultBlocksClaims(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	control, err := s.GetExecutionControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if control.ExecutionEnabled || control.KillSwitchActive {
		t.Fatalf("unexpected default execution control: %+v", control)
	}

	_, err = s.ClaimNextTask(
		ctx,
		"test-worker-01",
		"passive",
		"test-1",
		time.Minute,
	)
	if !errors.Is(err, ErrExecutionDisabled) {
		t.Fatalf("claim error = %v, want ErrExecutionDisabled", err)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "queued" {
		t.Fatalf("task status = %q, want queued", task.Status)
	}
}

func TestClaimIssuesHashedLeaseAndZeroRequestBudget(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "test-admin", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx,
		"test-worker-01",
		"passive",
		"test-1",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	if claim.TaskID != taskID {
		t.Fatalf("claimed task = %q, want %q", claim.TaskID, taskID)
	}
	if claim.RunID == "" {
		t.Fatal("worker run ID is empty")
	}
	if len(claim.LeaseToken) != 64 {
		t.Fatalf("lease token length = %d, want 64 hex characters", len(claim.LeaseToken))
	}
	if claim.RequestBudget != 0 {
		t.Fatalf("request budget = %d, want 0", claim.RequestBudget)
	}
	if len(claim.ScopeAssetIDs) != 1 || claim.ScopeAssetIDs[0] != scopeID {
		t.Fatalf("unexpected claimed scope: %#v", claim.ScopeAssetIDs)
	}

	var storedHash string
	var status string
	var requestBudget, requestsUsed int

	err = s.db.QueryRowContext(ctx, `
		SELECT status, lease_token_hash, request_budget, requests_used
		FROM worker_runs
		WHERE id = ?
	`, claim.RunID).Scan(
		&status,
		&storedHash,
		&requestBudget,
		&requestsUsed,
	)
	if err != nil {
		t.Fatal(err)
	}

	if status != "claimed" {
		t.Fatalf("worker run status = %q, want claimed", status)
	}
	if storedHash == "" || storedHash == claim.LeaseToken {
		t.Fatal("lease token was not stored exclusively as a hash")
	}
	if requestBudget != 0 || requestsUsed != 0 {
		t.Fatalf("request counters = %d/%d, want 0/0", requestsUsed, requestBudget)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "running" {
		t.Fatalf("task status = %q, want running", task.Status)
	}

	_, err = s.ClaimNextTask(
		ctx,
		"test-worker-02",
		"passive",
		"test-1",
		time.Minute,
	)
	if !errors.Is(err, ErrNoQueuedTask) {
		t.Fatalf("second claim error = %v, want ErrNoQueuedTask", err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
}

func TestExecutionControlKillSwitchMustBeExplicitlyCleared(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if err := s.SetExecutionEnabled(ctx, "test-admin", true); err != nil {
		t.Fatal(err)
	}

	if err := s.ActivateKillSwitch(
		ctx,
		"test-admin",
		"synthetic kill-switch test",
	); err != nil {
		t.Fatal(err)
	}

	if err := s.SetExecutionEnabled(ctx, "test-admin", true); !errors.Is(err, ErrKillSwitchActive) {
		t.Fatalf("enable while kill switch active returned %v", err)
	}

	control, err := s.GetExecutionControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if control.ExecutionEnabled || !control.KillSwitchActive {
		t.Fatalf("unexpected latched kill-switch state: %+v", control)
	}

	if err := s.ClearKillSwitch(
		ctx,
		"test-admin",
		"synthetic reset after review",
	); err != nil {
		t.Fatal(err)
	}

	control, err = s.GetExecutionControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if control.ExecutionEnabled || control.KillSwitchActive {
		t.Fatalf("kill-switch reset must leave execution disabled: %+v", control)
	}

	if err := s.SetExecutionEnabled(ctx, "test-admin", true); err != nil {
		t.Fatalf("explicit enable after reset: %v", err)
	}
}

func TestKillSwitchRequestsCancellationWithoutFalselyCompletingTask(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "test-admin", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx,
		"test-worker-01",
		"passive",
		"test-1",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ActivateKillSwitch(
		ctx,
		"test-admin",
		"synthetic emergency stop",
	); err != nil {
		t.Fatal(err)
	}

	var runStatus, cancelReason string
	var cancelRequested string

	err = s.db.QueryRowContext(ctx, `
		SELECT status, cancellation_reason, cancel_requested_at
		FROM worker_runs
		WHERE id = ?
	`, claim.RunID).Scan(&runStatus, &cancelReason, &cancelRequested)
	if err != nil {
		t.Fatal(err)
	}

	if runStatus != "cancel_requested" {
		t.Fatalf("worker status = %q, want cancel_requested", runStatus)
	}
	if cancelReason != "synthetic emergency stop" || cancelRequested == "" {
		t.Fatalf("cancellation request was not recorded: reason=%q at=%q", cancelReason, cancelRequested)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "running" {
		t.Fatalf("task status = %q; must remain running until worker acknowledgement", task.Status)
	}

	if err := s.ClearKillSwitch(
		ctx,
		"test-admin",
		"premature reset attempt",
	); err == nil {
		t.Fatal("kill switch cleared while worker cancellation was unacknowledged")
	}
}

func TestConcurrentClaimsCannotClaimSameTaskTwice(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "test-admin", true); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup

	type result struct {
		claim WorkerClaim
		err   error
	}
	results := make(chan result, 2)

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start

			claim, err := s.ClaimNextTask(
				ctx,
				"concurrent-worker",
				"passive",
				"test-1",
				time.Minute,
			)
			results <- result{claim: claim, err: err}
		}(i)
	}

	close(start)
	wg.Wait()
	close(results)

	successes := 0
	noTask := 0

	for result := range results {
		switch {
		case result.err == nil:
			successes++
			if result.claim.TaskID != taskID {
				t.Fatalf("claimed unexpected task %q", result.claim.TaskID)
			}
		case errors.Is(result.err, ErrNoQueuedTask):
			noTask++
		default:
			t.Fatalf("unexpected concurrent claim error: %v", result.err)
		}
	}

	if successes != 1 || noTask != 1 {
		t.Fatalf("claim results: successes=%d no-task=%d; want 1 and 1", successes, noTask)
	}

	var activeRuns int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM worker_runs
		WHERE task_id = ?
		  AND status IN ('claimed', 'running', 'cancel_requested')
	`, taskID).Scan(&activeRuns)
	if err != nil {
		t.Fatal(err)
	}
	if activeRuns != 1 {
		t.Fatalf("active worker runs for task = %d, want 1", activeRuns)
	}
}

func createClaimedExecutionWorker(t *testing.T) (*Store, WorkerClaim) {
	t.Helper()

	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	createQueuedExecutionTask(t, s, engagementID, authID, scopeID)
	if err := s.SetExecutionEnabled(ctx, "request-budget-test", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx, "budget-test-worker", "passive", "test-1", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	return s, claim
}

func TestWorkerRequestReservationRejectsZeroBudget(t *testing.T) {
	s, claim := createClaimedExecutionWorker(t)
	ctx := context.Background()

	err := s.ReserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	)
	if !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("reservation error = %v, want budget exhausted", err)
	}

	var budget, used int
	if err := s.db.QueryRowContext(ctx, `
        SELECT request_budget, requests_used FROM worker_runs WHERE id = ?
    `, claim.RunID).Scan(&budget, &used); err != nil {
		t.Fatal(err)
	}
	if budget != 0 || used != 0 {
		t.Fatalf("request counters = %d/%d, want 0/0", used, budget)
	}
}

func TestWorkerRequestReservationConsumesBudgetExactlyOnce(t *testing.T) {
	s, claim := createClaimedExecutionWorker(t)
	ctx := context.Background()

	// Test-only fixture. Production claims remain at zero.
	if _, err := s.db.ExecContext(ctx, `
        UPDATE worker_runs SET request_budget = 1 WHERE id = ?
    `, claim.RunID); err != nil {
		t.Fatal(err)
	}

	reserve := func() error {
		return s.ReserveWorkerRequest(
			ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
		)
	}

	if err := reserve(); err != nil {
		t.Fatalf("first reservation failed: %v", err)
	}
	if err := reserve(); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("second reservation error = %v, want budget exhausted", err)
	}

	var budget, used int
	if err := s.db.QueryRowContext(ctx, `
        SELECT request_budget, requests_used FROM worker_runs WHERE id = ?
    `, claim.RunID).Scan(&budget, &used); err != nil {
		t.Fatal(err)
	}
	if budget != 1 || used != 1 {
		t.Fatalf("request counters = %d/%d, want 1/1", used, budget)
	}
}

func TestWorkerRequestReservationRejectsInvalidCredentials(t *testing.T) {
	s, claim := createClaimedExecutionWorker(t)

	err := s.ReserveWorkerRequest(
		context.Background(), claim.WorkerID, claim.RunID,
		strings.Repeat("0", 64), claim.EngagementID,
	)
	if !errors.Is(err, ErrInvalidWorkerLease) {
		t.Fatalf("reservation error = %v, want invalid lease", err)
	}
}

func TestWorkerRequestReservationCannotExceedBudgetConcurrently(t *testing.T) {
	s, claim := createClaimedExecutionWorker(t)
	ctx := context.Background()

	if _, err := s.db.ExecContext(ctx, `
        UPDATE worker_runs SET request_budget = 1 WHERE id = ?
    `, claim.RunID); err != nil {
		t.Fatal(err)
	}

	const attempts = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes, exhausted := 0, 0
	var unexpected []error

	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.ReserveWorkerRequest(
				ctx, claim.WorkerID, claim.RunID,
				claim.LeaseToken, claim.EngagementID,
			)

			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
			case errors.Is(err, ErrWorkerRequestBudgetExhausted):
				exhausted++
			default:
				unexpected = append(unexpected, err)
			}
		}()
	}
	wg.Wait()

	if len(unexpected) != 0 {
		t.Fatalf("unexpected reservation errors: %v", unexpected)
	}
	if successes != 1 || exhausted != attempts-1 {
		t.Fatalf("successes=%d exhausted=%d; want 1 and %d",
			successes, exhausted, attempts-1)
	}

	var used int
	if err := s.db.QueryRowContext(ctx, `
        SELECT requests_used FROM worker_runs WHERE id = ?
    `, claim.RunID).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if used != 1 {
		t.Fatalf("requests_used = %d, want 1", used)
	}
}
