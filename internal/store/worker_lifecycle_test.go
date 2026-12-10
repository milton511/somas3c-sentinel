package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func setupClaimedWorkerForTest(t *testing.T) (
	*Store,
	string,
	WorkerClaim,
) {
	t.Helper()

	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "worker-test-admin", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx,
		"worker-test-01",
		"passive",
		"test-1",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	return s, taskID, claim
}

func TestWorkerHeartbeatAuthenticatesAndRenewsLease(t *testing.T) {
	s, _, claim := setupClaimedWorkerForTest(t)
	ctx := context.Background()

	result, err := s.HeartbeatWorker(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		90*time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}

	if result.WorkerRunStatus != "running" {
		t.Fatalf("worker status = %q, want running", result.WorkerRunStatus)
	}
	if result.CancellationRequested {
		t.Fatal("unexpected cancellation request")
	}

	newExpiry, err := time.Parse(time.RFC3339Nano, result.LeaseExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	oldExpiry, err := time.Parse(time.RFC3339Nano, claim.LeaseExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if !newExpiry.After(oldExpiry) {
		t.Fatalf("heartbeat did not extend the lease: old=%s new=%s", oldExpiry, newExpiry)
	}
}

func TestWorkerHeartbeatRejectsInvalidToken(t *testing.T) {
	s, _, claim := setupClaimedWorkerForTest(t)
	ctx := context.Background()

	_, err := s.HeartbeatWorker(
		ctx,
		claim.WorkerID,
		claim.RunID,
		"0000000000000000000000000000000000000000000000000000000000000000",
		time.Minute,
	)
	if !errors.Is(err, ErrInvalidWorkerLease) {
		t.Fatalf("heartbeat error = %v, want ErrInvalidWorkerLease", err)
	}

	var status string
	if err := s.db.QueryRowContext(ctx,
		"SELECT status FROM worker_runs WHERE id = ?",
		claim.RunID,
	).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "claimed" {
		t.Fatalf("worker status = %q; invalid token changed state", status)
	}
}

func TestCancellationRequestHeartbeatAndAcknowledgement(t *testing.T) {
	s, taskID, claim := setupClaimedWorkerForTest(t)
	ctx := context.Background()

	if err := s.RequestTaskCancellation(
		ctx,
		"worker-test-admin",
		taskID,
		"operator requested stop",
	); err != nil {
		t.Fatal(err)
	}

	heartbeat, err := s.HeartbeatWorker(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !heartbeat.CancellationRequested {
		t.Fatal("worker did not receive cancellation request")
	}
	if heartbeat.WorkerRunStatus != "cancel_requested" {
		t.Fatalf("worker status = %q, want cancel_requested", heartbeat.WorkerRunStatus)
	}

	if err := s.AcknowledgeWorkerCancellation(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		"synthetic worker stopped",
	); err != nil {
		t.Fatal(err)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "cancelled" {
		t.Fatalf("task status = %q, want cancelled", task.Status)
	}

	var status, acknowledged string
	err = s.db.QueryRowContext(ctx, `
		SELECT status, cancel_acknowledged_at
		FROM worker_runs
		WHERE id = ?
	`, claim.RunID).Scan(&status, &acknowledged)
	if err != nil {
		t.Fatal(err)
	}
	if status != "cancelled" || acknowledged == "" {
		t.Fatalf("worker cancellation not recorded: status=%s acknowledged=%s", status, acknowledged)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerCompletionClosesTaskAndRun(t *testing.T) {
	s, taskID, claim := setupClaimedWorkerForTest(t)
	ctx := context.Background()

	if _, err := s.HeartbeatWorker(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, time.Minute,
	); err != nil {
		t.Fatal(err)
	}

	if err := s.CompleteWorkerRun(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken,
		"synthetic database-only test completed",
	); err != nil {
		t.Fatal(err)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "completed" {
		t.Fatalf("task status = %q, want completed", task.Status)
	}

	var status string
	if err := s.db.QueryRowContext(ctx,
		"SELECT status FROM worker_runs WHERE id = ?",
		claim.RunID,
	).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "completed" {
		t.Fatalf("worker run status = %q, want completed", status)
	}
}

func TestExpiredWorkerLeasePausesTaskWithoutRequeue(t *testing.T) {
	s, taskID, claim := setupClaimedWorkerForTest(t)
	ctx := context.Background()

	past := timestamp(time.Now().UTC().Add(-time.Minute))
	if _, err := s.db.ExecContext(ctx, `
		UPDATE worker_runs
		SET lease_expires_at = ?
		WHERE id = ?
	`, past, claim.RunID); err != nil {
		t.Fatal(err)
	}

	recovered, err := s.RecoverExpiredWorkerRuns(ctx, "worker-recovery-test")
	if err != nil {
		t.Fatal(err)
	}
	if recovered != 1 {
		t.Fatalf("recovered runs = %d, want 1", recovered)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "paused" {
		t.Fatalf("task status = %q, want paused", task.Status)
	}

	var runStatus string
	if err := s.db.QueryRowContext(ctx,
		"SELECT status FROM worker_runs WHERE id = ?",
		claim.RunID,
	).Scan(&runStatus); err != nil {
		t.Fatal(err)
	}
	if runStatus != "lease_expired" {
		t.Fatalf("worker status = %q, want lease_expired", runStatus)
	}

	recovered, err = s.RecoverExpiredWorkerRuns(ctx, "worker-recovery-test")
	if err != nil {
		t.Fatal(err)
	}
	if recovered != 0 {
		t.Fatalf("second recovery recovered %d runs; want 0", recovered)
	}

	var queued int
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM tasks WHERE id = ? AND status = 'queued'",
		taskID,
	).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != 0 {
		t.Fatal("expired task was automatically requeued")
	}
}

func TestKillSwitchWorkerCanAcknowledgeAndThenBeCleared(t *testing.T) {
	s, _, claim := setupClaimedWorkerForTest(t)
	ctx := context.Background()

	if err := s.ActivateKillSwitch(
		ctx,
		"worker-test-admin",
		"synthetic emergency stop",
	); err != nil {
		t.Fatal(err)
	}

	heartbeat, err := s.HeartbeatWorker(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !heartbeat.CancellationRequested {
		t.Fatal("kill switch was not delivered to the worker")
	}

	if err := s.AcknowledgeWorkerCancellation(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		"synthetic worker acknowledged emergency stop",
	); err != nil {
		t.Fatal(err)
	}

	if err := s.ClearKillSwitch(
		ctx,
		"worker-test-admin",
		"synthetic worker termination verified",
	); err != nil {
		t.Fatal(err)
	}

	control, err := s.GetExecutionControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if control.KillSwitchActive || control.ExecutionEnabled {
		t.Fatalf("unexpected control state after reset: %+v", control)
	}
}

func TestFailedWorkerPausesTaskForReview(t *testing.T) {
	s, taskID, claim := setupClaimedWorkerForTest(t)
	ctx := context.Background()

	if err := s.FailWorkerRun(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		17,
		"synthetic worker failure test",
	); err != nil {
		t.Fatal(err)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "paused" {
		t.Fatalf("task status = %q, want paused", task.Status)
	}

	var runStatus string
	var exitCode int
	err = s.db.QueryRowContext(ctx, `
        SELECT status, exit_code
        FROM worker_runs WHERE id = ?
    `, claim.RunID).Scan(&runStatus, &exitCode)
	if err != nil {
		t.Fatal(err)
	}
	if runStatus != "failed" || exitCode != 17 {
		t.Fatalf("worker result = %s/%d, want failed/17", runStatus, exitCode)
	}
}
