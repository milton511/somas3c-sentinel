package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"somas3c-sentinel/internal/store"
	"somas3c-sentinel/internal/supervisor"
)

// The supervisor launches os.Executable(). During go test, that executable
// is the test binary. Intercept its private child-mode invocation before the
// Go test flag parser starts, then run the actual bounded child implementation.
func init() {
	if len(os.Args) >= 2 && os.Args[1] == "__synthetic-child" {
		if err := runSyntheticChild(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "synthetic test child:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func setupSupervisorTest(t *testing.T, enableExecution bool) (*store.Store, string) {
	t.Helper()

	ctx := context.Background()

	dbPath := filepath.Join(t.TempDir(), "sentinel.db")
	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	engagementID, err := s.CreateEngagement(ctx, "test-operator", store.EngagementInput{
		Name:    "Supervisor integration test",
		Client:  "Local test environment",
		Purpose: "Verify synthetic worker lifecycle",
	})
	if err != nil {
		t.Fatalf("create engagement: %v", err)
	}

	now := time.Now().UTC()
	authorizationID, err := s.AddAuthorization(ctx, "test-operator", store.AuthorizationInput{
		EngagementID:   engagementID,
		DocumentRef:    "synthetic-test-authorization.pdf",
		DocumentSHA256: strings.Repeat("a", 64),
		SignedBy:       "Test Owner",
		StartsAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("add authorization: %v", err)
	}

	if err := s.ApproveAuthorization(ctx, "test-approver", authorizationID); err != nil {
		t.Fatalf("approve authorization: %v", err)
	}

	scopeID, err := s.AddScopeAsset(ctx, "test-operator", store.ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "example.com",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatalf("add scope asset: %v", err)
	}

	if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err != nil {
		t.Fatalf("approve scope asset: %v", err)
	}

	if err := s.ActivateEngagement(ctx, "test-operator", engagementID); err != nil {
		t.Fatalf("activate engagement: %v", err)
	}

	taskID, err := s.CreateTask(ctx, "test-operator", store.TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authorizationID,
		Title:           "Synthetic supervisor lifecycle test",
		Phase:           "recon",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	if err := s.QueueTask(ctx, "test-operator", taskID); err != nil {
		t.Fatalf("queue task: %v", err)
	}

	if enableExecution {
		if err := s.SetExecutionEnabled(ctx, "test-operator", true); err != nil {
			t.Fatalf("enable test execution: %v", err)
		}
	}

	return s, taskID
}

// supervisorTestAdapter adapts *store.Store to the supervisor.WorkerLifecycle
// and supervisor.RequestExecutor interfaces. It owns resolver and transport
// configuration.
type supervisorTestAdapter struct {
	*store.Store
}

func (a *supervisorTestAdapter) ClaimNextTask(
	ctx context.Context, workerID, workerType, workerVersion string,
	leaseDuration time.Duration,
) (supervisor.WorkerClaim, error) {
	claim, err := a.Store.ClaimNextTask(ctx, workerID, workerType, workerVersion, leaseDuration)
	if err != nil {
		return supervisor.WorkerClaim{}, err
	}
	return supervisor.WorkerClaim{
		RunID:           claim.RunID,
		TaskID:          claim.TaskID,
		EngagementID:    claim.EngagementID,
		AuthorizationID: claim.AuthorizationID,
		Title:           claim.Title,
		Phase:           claim.Phase,
		WorkerID:        claim.WorkerID,
		WorkerType:      claim.WorkerType,
		WorkerVersion:   claim.WorkerVersion,
		LeaseToken:      claim.LeaseToken,
		LeaseExpiresAt:  claim.LeaseExpiresAt,
		RequestBudget:   claim.RequestBudget,
	}, nil
}

func (a *supervisorTestAdapter) HeartbeatWorker(
	ctx context.Context, workerID, runID, token string,
	leaseDuration time.Duration,
) (supervisor.WorkerHeartbeatResult, error) {
	result, err := a.Store.HeartbeatWorker(ctx, workerID, runID, token, leaseDuration)
	if err != nil {
		return supervisor.WorkerHeartbeatResult{}, err
	}
	return supervisor.WorkerHeartbeatResult{
		WorkerRunStatus:       result.WorkerRunStatus,
		CancellationRequested: result.CancellationRequested,
		LeaseExpiresAt:        result.LeaseExpiresAt,
	}, nil
}

func (a *supervisorTestAdapter) GetWorkerRunBudgetStatus(
	ctx context.Context, runID string,
) (supervisor.BudgetGrantStatus, error) {
	status, err := a.Store.GetWorkerRunBudgetStatus(ctx, runID)
	if err != nil {
		return supervisor.BudgetGrantStatus{}, err
	}
	return supervisor.BudgetGrantStatus{
		RunID:                status.RunID,
		EngagementID:         status.EngagementID,
		GrantID:              status.GrantID,
		GrantedBudget:        status.GrantedBudget,
		EffectiveLimit:       status.EffectiveLimit,
		RequestsConsumed:     status.RequestsConsumed,
		RemainingRequests:    status.RemainingRequests,
		GrantStatus:          status.GrantStatus,
		EngagementCap:        status.EngagementCap,
		CumulativeAllocation: status.CumulativeAllocation,
	}, nil
}

func (a *supervisorTestAdapter) AcknowledgeWorkerCancellation(
	ctx context.Context, workerID, runID, token, message string,
) error {
	return a.Store.AcknowledgeWorkerCancellation(ctx, workerID, runID, token, message)
}

func (a *supervisorTestAdapter) RequestTaskCancellation(
	ctx context.Context, actor, taskID, reason string,
) error {
	return a.Store.RequestTaskCancellation(ctx, actor, taskID, reason)
}

func (a *supervisorTestAdapter) FailWorkerRun(
	ctx context.Context, workerID, runID, token string,
	exitCode int, reason string,
) error {
	return a.Store.FailWorkerRun(ctx, workerID, runID, token, exitCode, reason)
}

func (a *supervisorTestAdapter) CompleteWorkerRun(
	ctx context.Context, workerID, runID, token, summary string,
) error {
	return a.Store.CompleteWorkerRun(ctx, workerID, runID, token, summary)
}

func (a *supervisorTestAdapter) FetchHTTPSForWorker(
	ctx context.Context, workerID, runID, leaseToken,
	engagementID, rawURL, method string,
) (supervisor.FetchResult, error) {
	result, err := a.Store.FetchHTTPSForWorker(
		ctx, workerID, runID, leaseToken,
		engagementID, rawURL, method,
	)
	if err != nil {
		return supervisor.FetchResult{}, mapFetchError(err)
	}
	return supervisor.FetchResult{
		StatusCode:  result.StatusCode,
		ContentType: result.ContentType,
		Body:        result.Body,
		BodyBytes:   result.BodyBytes,
		RemoteIP:    result.RemoteIP,
		Duration:    result.Duration,
		Redirect:    result.Redirect,
	}, nil
}

var _ supervisor.WorkerLifecycle = (*supervisorTestAdapter)(nil)
var _ supervisor.RequestExecutor = (*supervisorTestAdapter)(nil)

func TestRunCLIRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "no arguments"},
		{name: "unknown command", args: []string{"unknown"}},
		{name: "missing worker ID", args: []string{"run-synthetic"}},
		{
			name: "duration below minimum",
			args: []string{"run-synthetic", "--worker-id", "test", "--duration", "500ms"},
		},
		{
			name: "duration above maximum",
			args: []string{"run-synthetic", "--worker-id", "test", "--duration", "61s"},
		},
		{
			name: "unexpected positional argument",
			args: []string{"run-synthetic", "--worker-id", "test", "extra"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := runCLI(tt.args); err == nil {
				t.Fatal("expected invalid input to be rejected")
			}
		})
	}
}

func TestRunSyntheticChildEnforcesDurationAndArguments(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "duration below minimum",
			args: []string{"--duration", "500ms"},
		},
		{
			name: "duration above maximum",
			args: []string{"--duration", "61s"},
		},
		{
			name: "unexpected argument",
			args: []string{"--duration", "1s", "extra"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := runSyntheticChild(tt.args); err == nil {
				t.Fatal("expected invalid child input to be rejected")
			}
		})
	}
}

func TestRunSyntheticChildCompletesWithinBounds(t *testing.T) {
	if err := runSyntheticChild([]string{"--duration", "1s"}); err != nil {
		t.Fatalf("valid synthetic child failed: %v", err)
	}
}

func TestSupervisorGrantWaitTimeoutFailsClosed(t *testing.T) {
	s, taskID := setupSupervisorTest(t, true)

	// No operator grant is issued. With a short grant-wait timeout the
	// supervisor must fail closed and not requeue the task.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	adapter := &supervisorTestAdapter{Store: s}
	if err := supervisor.SuperviseTask(
		ctx, adapter, adapter, "test-synthetic-worker", "https://127.0.0.1:443/",
		time.Second, 1*time.Second,
	); err != nil {
		t.Fatalf("supervise synthetic task: %v", err)
	}

	task, err := s.GetTask(context.Background(), taskID)
	if err != nil {
		t.Fatalf("get task after supervisor run: %v", err)
	}
	if task.Status == "completed" {
		t.Fatalf("task status = %q, want not completed (no grant)", task.Status)
	}

	auditCount, err := s.VerifyAuditChain(context.Background())
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if auditCount == 0 {
		t.Fatal("expected supervisor lifecycle audit events")
	}
}

func TestSupervisorDoesNotClaimWhenExecutionDisabled(t *testing.T) {
	s, taskID := setupSupervisorTest(t, false)

	adapter := &supervisorTestAdapter{Store: s}
	if err := supervisor.SuperviseTask(
		context.Background(),
		adapter, adapter,
		"test-synthetic-worker", "https://127.0.0.1:443/",
		time.Second, defaultGrantWaitTimeout,
	); err == nil {
		t.Fatal("expected claim to fail while execution is disabled")
	}

	task, getErr := s.GetTask(context.Background(), taskID)
	if getErr != nil {
		t.Fatalf("get task after rejected claim: %v", getErr)
	}
	if task.Status != "queued" {
		t.Fatalf("task status = %q, want queued", task.Status)
	}
}
