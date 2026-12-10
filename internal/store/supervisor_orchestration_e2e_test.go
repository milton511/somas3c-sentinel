//go:build integration

package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"somas3c-sentinel/internal/supervisor"
)

func TestSupervisorEndToEndOrchestration(t *testing.T) {
	server, clientTLS := startIPTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("e2e-ok"))
		},
	))

	ctx := context.Background()
	s := openTestStore(t)

	engagementID := createActiveRuntimeEngagement(t, s)
	if err := s.SetExecutionEnabled(ctx, "e2e-operator", true); err != nil {
		t.Fatal(err)
	}

	_, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split server address: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse server port: %v", err)
	}

	scopeID, err := s.AddScopeAsset(ctx, "e2e-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "ip",
		Value:        "127.0.0.1",
		Ports:        []int{port},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "e2e-approver", scopeID); err != nil {
		t.Fatal(err)
	}

	authID := authorizationIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	s.testOnlyAllowLoopback = true

	claimCh := make(chan string, 1)
	adapter := &supervisorTestAdapter{
		Store:     s,
		claimCh:   claimCh,
		server:    server,
		clientTLS: clientTLS,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- supervisor.SuperviseTask(ctx, adapter, adapter, "e2e-worker",
			"https://127.0.0.1:"+portStr+"/", 10*time.Second, 5*time.Second)
	}()

	var runID string
	select {
	case runID = <-claimCh:
		if err := s.SetEngagementRequestBudgetCap(ctx, "e2e-operator", engagementID, 2); err != nil {
			t.Fatalf("set engagement cap: %v", err)
		}
		if err := s.GrantWorkerRunBudget(ctx, "e2e-operator", runID, 2); err != nil {
			t.Fatalf("grant budget: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for claim signal")
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("supervisor orchestration: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for supervisor to complete")
	}

	status, err := s.GetWorkerRunBudgetStatus(ctx, runID)
	if err != nil {
		t.Fatalf("budget status: %v", err)
	}
	if status.RequestsConsumed != 2 {
		t.Fatalf("requests consumed = %d, want 2", status.RequestsConsumed)
	}
	if status.RemainingRequests != 0 {
		t.Fatalf("remaining requests = %d, want 0", status.RemainingRequests)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if task.Status != "completed" {
		t.Fatalf("task status = %q, want completed", task.Status)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorZeroBudgetTimeout(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	if err := s.SetExecutionEnabled(ctx, "e2e-operator", true); err != nil {
		t.Fatal(err)
	}

	authID := authorizationIDFor(t, s, engagementID)
	scopeID, err := s.AddScopeAsset(ctx, "e2e-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "ip",
		Value:        "127.0.0.1",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "e2e-approver", scopeID); err != nil {
		t.Fatal(err)
	}

	_ = createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	s.testOnlyAllowLoopback = true

	claim, err := s.ClaimNextTask(ctx, "e2e-worker", "synthetic", "1.0.0", time.Minute)
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}
	if claim.RequestBudget != 0 {
		t.Fatalf("initial request budget = %d, want 0", claim.RequestBudget)
	}

	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("reserve with zero budget error = %v, want budget exhausted", err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

type supervisorTestAdapter struct {
	*Store
	claimCh   chan<- string
	server    *httptest.Server
	clientTLS *tls.Config
}

func (a *supervisorTestAdapter) ClaimNextTask(
	ctx context.Context, workerID, workerType, workerVersion string,
	leaseDuration time.Duration,
) (supervisor.WorkerClaim, error) {
	claim, err := a.Store.ClaimNextTask(ctx, workerID, workerType, workerVersion, leaseDuration)
	if err != nil {
		return supervisor.WorkerClaim{}, err
	}
	select {
	case a.claimCh <- claim.RunID:
	default:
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
	var (
		result FetchResult
		err    error
	)
	if a.server != nil {
		// Integration tests use the generated local certificate and a
		// loopback-pinned dialer without weakening production verification.
		result, err = a.Store.fetchHTTPSForWorkerWithDialer(
			ctx, workerID, runID, leaseToken, engagementID, rawURL, method,
			nil, localOnlyTestDialer(a.server), a.clientTLS,
		)
	} else {
		result, err = a.Store.FetchHTTPSForWorker(
			ctx, workerID, runID, leaseToken,
			engagementID, rawURL, method,
		)
	}
	if err != nil {
		return supervisor.FetchResult{}, mapSupervisorFetchError(err)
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

func mapSupervisorFetchError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrWorkerRequestBudgetExhausted):
		return fmt.Errorf("%w: %v", supervisor.ErrBudgetExhausted, err)
	case errors.Is(err, ErrWorkerLeaseExpired):
		return fmt.Errorf("%w: %v", supervisor.ErrLeaseExpired, err)
	case errors.Is(err, ErrWorkerRunInactive):
		return fmt.Errorf("%w: %v", supervisor.ErrWorkerRunInactive, err)
	case errors.Is(err, ErrNoActiveBudgetGrant):
		return fmt.Errorf("%w: %v", supervisor.ErrNoActiveBudgetGrant, err)
	case errors.Is(err, ErrCancellationPending):
		return fmt.Errorf("%w: %v", supervisor.ErrCancellationPending, err)
	case errors.Is(err, ErrInvalidWorkerLease):
		return fmt.Errorf("%w: %v", supervisor.ErrWorkerRunInactive, err)
	default:
		return err
	}
}

var _ supervisor.WorkerLifecycle = (*supervisorTestAdapter)(nil)
var _ supervisor.RequestExecutor = (*supervisorTestAdapter)(nil)
