// Package supervisor coordinates the controlled worker lifecycle:
//
//	claim -> await operator grant -> heartbeat -> grant detection ->
//	guarded requests -> reservation consumption -> completion/failure -> audit.
//
// The supervisor never grants or increases its own budget. It only observes
// the grant through a read-only status API while keeping its lease alive.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// supervisorHeartbeatInterval controls how often the lease is renewed and the
// cancellation/kill-switch state is observed. It is package-private so focused
// unit tests can shorten the interval without adding a public configuration
// surface.
var supervisorHeartbeatInterval = 3 * time.Second

const supervisorLeaseDuration = 30 * time.Second

// WorkerClaim is the supervisor-owned view of a claimed worker run.
type WorkerClaim struct {
	RunID           string
	TaskID          string
	EngagementID    string
	AuthorizationID string
	Title           string
	Phase           string
	WorkerID        string
	WorkerType      string
	WorkerVersion   string
	LeaseToken      string
	LeaseExpiresAt  string
	RequestBudget   int
}

// WorkerHeartbeatResult is the supervisor-owned view of a heartbeat response.
type WorkerHeartbeatResult struct {
	WorkerRunStatus       string
	CancellationRequested bool
	LeaseExpiresAt        string
}

// BudgetGrantStatus is the supervisor-owned view of a worker run's budget.
type BudgetGrantStatus struct {
	RunID                string
	EngagementID         string
	GrantID              string
	GrantedBudget        int
	EffectiveLimit       int
	RequestsConsumed     int
	RemainingRequests    int
	GrantStatus          string
	EngagementCap        int
	CumulativeAllocation int
}

// FetchResult is the supervisor-owned view of a guarded HTTP fetch result.
type FetchResult struct {
	StatusCode  int
	ContentType string
	Body        []byte
	BodyBytes   int
	RemoteIP    string
	Duration    time.Duration
	Redirect    bool
}

// WorkerLifecycle is the narrow interface the orchestrator needs from the
// store. It is intentionally small and owned by the supervisor package so
// that callers (CLI, tests) can adapt their own store handles without the
// supervisor importing the store package.
type WorkerLifecycle interface {
	ClaimNextTask(ctx context.Context, workerID, workerType, workerVersion string, leaseDuration time.Duration) (WorkerClaim, error)
	HeartbeatWorker(ctx context.Context, workerID, runID, token string, leaseDuration time.Duration) (WorkerHeartbeatResult, error)
	GetWorkerRunBudgetStatus(ctx context.Context, runID string) (BudgetGrantStatus, error)
	AcknowledgeWorkerCancellation(ctx context.Context, workerID, runID, token, message string) error
	RequestTaskCancellation(ctx context.Context, actor, taskID, reason string) error
	FailWorkerRun(ctx context.Context, workerID, runID, token string, exitCode int, reason string) error
	CompleteWorkerRun(ctx context.Context, workerID, runID, token, summary string) error
}

// RequestExecutor is the narrow interface the orchestrator uses to make
// guarded HTTP requests. DNS resolution and transport configuration belong to
// the execution adapter, not to this interface.
type RequestExecutor interface {
	FetchHTTPSForWorker(ctx context.Context, workerID, runID, leaseToken,
		engagementID, rawURL, method string) (FetchResult, error)
}

// Typed error categories. These are compared by equality, not string
// matching, so production and test adapters can map store errors to them
// deterministically.
var (
	ErrGrantTimeout        = errors.New("budget grant wait timeout")
	ErrBudgetExhausted     = errors.New("worker request budget is exhausted")
	ErrGrantRevoked        = errors.New("budget grant revoked")
	ErrLeaseExpired        = errors.New("worker lease has expired")
	ErrTransportFailure    = errors.New("transport failure")
	ErrPolicyRejection     = errors.New("policy rejection")
	ErrNoActiveBudgetGrant = errors.New("no active budget grant for this worker run")
	ErrWorkerRunInactive   = errors.New("worker run is not active")
	ErrCancellationPending = errors.New("worker cancellation is pending")
)

// SuperviseTask runs the complete controlled worker lifecycle through the
// provided lifecycle and executor adapters. It never grants or increases its
// own budget; it only observes the grant through the read-only status API
// while keeping its lease alive.
//
// Heartbeating and cancellation/kill-switch observation run in a single
// background goroutine for the entire run, so they continue while a guarded
// HTTP request is in flight. A cancellation signal cancels the active request
// context. The supervisor waits for the fetch (and therefore its request
// reservation finalization) to return before acknowledging cancellation.
//
// Completion depends on the actual workload outcome: a task that performs
// zero successful requests because execution could not begin is recorded as
// failed, never as completed. Normal budget exhaustion after at least one
// successful request is completed.
func SuperviseTask(
	ctx context.Context,
	lifecycle WorkerLifecycle,
	executor RequestExecutor,
	workerID string,
	targetURL string,
	duration time.Duration,
	grantWaitTimeout time.Duration,
) error {
	claim, err := lifecycle.ClaimNextTask(ctx, workerID, "synthetic", "1.0.0", supervisorLeaseDuration)
	if err != nil {
		return fmt.Errorf("claim next task: %w", err)
	}

	// One monitor goroutine owns heartbeats for the entire run. It is the only
	// source of lease renewal and cancellation observation, so heartbeat calls
	// can never overlap.
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	workCtx, cancelWork := context.WithCancel(ctx)

	var (
		cancellationRequested atomic.Bool
		heartbeatFailure      atomic.Bool
		cancelOnce            sync.Once
	)

	requestCancellation := func() {
		cancelOnce.Do(func() {
			cancellationRequested.Store(true)
			cancelWork()
		})
	}

	heartbeatErrCh := make(chan error, 1)
	recordHeartbeatError := func(err error) {
		heartbeatFailure.Store(true)
		select {
		case heartbeatErrCh <- err:
		default:
		}
		// Stop an in-flight request promptly so the supervisor can record the
		// failure instead of waiting for the transport timeout.
		cancelWork()
	}

	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(supervisorHeartbeatInterval)
		defer ticker.Stop()

		for {
			select {
			case <-monitorCtx.Done():
				return
			case <-ticker.C:
			}

			heartbeat, err := lifecycle.HeartbeatWorker(
				monitorCtx, claim.WorkerID, claim.RunID, claim.LeaseToken,
				supervisorLeaseDuration,
			)
			if err != nil {
				if monitorCtx.Err() != nil {
					return
				}
				recordHeartbeatError(err)
				return
			}
			if heartbeat.CancellationRequested {
				requestCancellation()
				return
			}
		}
	}()

	stopMonitoring := func() {
		stopMonitor()
		<-monitorDone
	}
	defer stopMonitoring()

	// Wait for an operator to grant a request budget. The monitor keeps the
	// lease alive and cancels workCtx if cancellation or the kill switch is
	// observed while waiting.
	_, err = waitForGrant(
		workCtx, lifecycle, claim.WorkerID, claim.RunID, claim.LeaseToken,
		grantWaitTimeout,
	)
	if err != nil {
		stopMonitoring()

		if cancellationRequested.Load() {
			return acknowledgeCancellation(ctx, lifecycle, claim)
		}
		if hbErr := takeHeartbeatError(heartbeatErrCh); hbErr != nil {
			return failRun(
				ctx, lifecycle, claim, 1,
				fmt.Sprintf("heartbeat failed while waiting for budget grant: %v", hbErr),
			)
		}
		if errors.Is(err, ErrGrantTimeout) {
			return failRun(
				ctx, lifecycle, claim, 1,
				"budget grant not received before the grant-wait timeout",
			)
		}
		if ctx.Err() != nil {
			return fmt.Errorf("supervise task canceled before budget grant: %w", ctx.Err())
		}
		return failRun(ctx, lifecycle, claim, 1, err.Error())
	}

	requestsMade := 0
	executionFailed := false

	workloadDeadline := time.Now().Add(duration)

	for {
		if cancellationRequested.Load() {
			break
		}
		if time.Now().After(workloadDeadline) {
			break
		}

		status, err := lifecycle.GetWorkerRunBudgetStatus(workCtx, claim.RunID)
		if err != nil {
			if cancellationRequested.Load() {
				break
			}
			executionFailed = true
			break
		}
		if status.RemainingRequests <= 0 {
			break
		}

		result, fetchErr := executor.FetchHTTPSForWorker(
			workCtx, claim.WorkerID, claim.RunID, claim.LeaseToken,
			claim.EngagementID, targetURL, "GET",
		)
		_ = result

		// Cancellation wins over any error caused by canceling the request
		// context. The fetch has already returned, which means request
		// reservation finalization has completed.
		if cancellationRequested.Load() {
			break
		}
		if fetchErr != nil {
			if errors.Is(fetchErr, ErrBudgetExhausted) ||
				errors.Is(fetchErr, ErrGrantRevoked) ||
				errors.Is(fetchErr, ErrLeaseExpired) ||
				errors.Is(fetchErr, ErrWorkerRunInactive) ||
				errors.Is(fetchErr, ErrNoActiveBudgetGrant) ||
				errors.Is(fetchErr, ErrCancellationPending) {
				break
			}
			executionFailed = true
			break
		}
		requestsMade++
	}

	// Stop the monitor before any terminal transition so no heartbeat can
	// race with completion, failure, or cancellation acknowledgement.
	stopMonitoring()

	// Observe cancellation one last time before deciding the terminal state.
	// This closes the window between the final workload iteration and the
	// completion/failure transition.
	if !cancellationRequested.Load() {
		heartbeat, hbErr := lifecycle.HeartbeatWorker(
			ctx, claim.WorkerID, claim.RunID, claim.LeaseToken,
			supervisorLeaseDuration,
		)
		if hbErr != nil {
			executionFailed = true
		} else if heartbeat.CancellationRequested {
			requestCancellation()
		}
	}
	if cancellationRequested.Load() {
		return acknowledgeCancellation(ctx, lifecycle, claim)
	}
	if hbErr := takeHeartbeatError(heartbeatErrCh); hbErr != nil {
		executionFailed = true
	}

	// A task that performed zero successful requests because execution could
	// not begin is recorded as failed, never as completed.
	if executionFailed || requestsMade == 0 {
		return failRun(
			ctx, lifecycle, claim, 1,
			fmt.Sprintf("execution incomplete; requests_made=%d execution_failed=%v", requestsMade, executionFailed),
		)
	}

	// At least one successful request was made and no genuine failure
	// occurred: record normal completion.
	if err := lifecycle.CompleteWorkerRun(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken,
		fmt.Sprintf("synthetic workload completed; requests_made=%d", requestsMade),
	); err != nil {
		return err
	}

	return nil
}

func failRun(
	ctx context.Context,
	lifecycle WorkerLifecycle,
	claim WorkerClaim,
	exitCode int,
	reason string,
) error {
	return lifecycle.FailWorkerRun(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, exitCode, reason,
	)
}

func acknowledgeCancellation(
	ctx context.Context,
	lifecycle WorkerLifecycle,
	claim WorkerClaim,
) error {
	if err := lifecycle.AcknowledgeWorkerCancellation(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken,
		"cancellation acknowledged during workload execution",
	); err != nil {
		return fmt.Errorf("acknowledge cancellation: %w", err)
	}
	return nil
}

func takeHeartbeatError(ch <-chan error) error {
	select {
	case err := <-ch:
		return err
	default:
		return nil
	}
}

// waitForGrant polls the read-only budget status at the heartbeat cadence until
// an operator grants a non-zero remaining budget, cancellation is requested,
// the lease expires, or the timeout expires. It never grants or increases the
// budget itself.
func waitForGrant(
	ctx context.Context,
	lifecycle WorkerLifecycle,
	workerID string,
	runID string,
	token string,
	grantWaitTimeout time.Duration,
) (BudgetGrantStatus, error) {
	deadline := time.Now().Add(grantWaitTimeout)
	ticker := time.NewTicker(supervisorHeartbeatInterval)
	defer ticker.Stop()

	for {
		if time.Now().After(deadline) {
			return BudgetGrantStatus{}, ErrGrantTimeout
		}
		if ctx.Err() != nil {
			return BudgetGrantStatus{}, ctx.Err()
		}

		status, err := lifecycle.GetWorkerRunBudgetStatus(ctx, runID)
		if err != nil {
			return BudgetGrantStatus{}, err
		}
		if status.RemainingRequests > 0 {
			return status, nil
		}

		select {
		case <-ticker.C:
		case <-ctx.Done():
			return BudgetGrantStatus{}, ctx.Err()
		}
	}
}
