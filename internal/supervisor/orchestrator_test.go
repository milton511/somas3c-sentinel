package supervisor

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeLifecycle struct {
	mu sync.Mutex

	claim WorkerClaim

	heartbeats            int
	activeHeartbeats      int
	maxActiveHeartbeats   int
	heartbeatDelay        time.Duration
	cancelAfterHeartbeats int

	budgetRemaining int

	acknowledged bool
	failed       bool
	completed    bool
	failReason   string
	events       []string
}

func (f *fakeLifecycle) ClaimNextTask(
	_ context.Context, workerID, workerType, workerVersion string,
	leaseDuration time.Duration,
) (WorkerClaim, error) {
	f.record("claim")
	claim := f.claim
	claim.WorkerID = workerID
	claim.WorkerType = workerType
	claim.WorkerVersion = workerVersion
	return claim, nil
}

func (f *fakeLifecycle) HeartbeatWorker(
	_ context.Context, _, _, _ string, _ time.Duration,
) (WorkerHeartbeatResult, error) {
	f.mu.Lock()
	f.heartbeats++
	n := f.heartbeats
	f.activeHeartbeats++
	if f.activeHeartbeats > f.maxActiveHeartbeats {
		f.maxActiveHeartbeats = f.activeHeartbeats
	}
	delay := f.heartbeatDelay
	cancelAfter := f.cancelAfterHeartbeats
	f.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}

	f.mu.Lock()
	f.activeHeartbeats--
	f.mu.Unlock()

	if cancelAfter > 0 && n >= cancelAfter {
		return WorkerHeartbeatResult{
			WorkerRunStatus:       "cancel_requested",
			CancellationRequested: true,
		}, nil
	}
	return WorkerHeartbeatResult{WorkerRunStatus: "running"}, nil
}

func (f *fakeLifecycle) GetWorkerRunBudgetStatus(
	_ context.Context, _ string,
) (BudgetGrantStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return BudgetGrantStatus{RemainingRequests: f.budgetRemaining}, nil
}

func (f *fakeLifecycle) AcknowledgeWorkerCancellation(
	_ context.Context, _, _, _, _ string,
) error {
	f.mu.Lock()
	f.acknowledged = true
	f.mu.Unlock()
	f.record("acknowledged")
	return nil
}

func (f *fakeLifecycle) RequestTaskCancellation(
	_ context.Context, _, _, _ string,
) error {
	return nil
}

func (f *fakeLifecycle) FailWorkerRun(
	_ context.Context, _, _, _ string, _ int, reason string,
) error {
	f.mu.Lock()
	f.failed = true
	f.failReason = reason
	f.mu.Unlock()
	f.record("failed")
	return nil
}

func (f *fakeLifecycle) CompleteWorkerRun(
	_ context.Context, _, _, _, _ string,
) error {
	f.mu.Lock()
	f.completed = true
	f.mu.Unlock()
	f.record("completed")
	return nil
}

func (f *fakeLifecycle) record(event string) {
	f.mu.Lock()
	f.events = append(f.events, event)
	f.mu.Unlock()
}

func (f *fakeLifecycle) heartbeatCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heartbeats
}

func (f *fakeLifecycle) maxConcurrentHeartbeats() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxActiveHeartbeats
}

func (f *fakeLifecycle) state() (ack, failed, completed bool, events []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.acknowledged, f.failed, f.completed, append([]string(nil), f.events...)
}

type fakeExecutor struct {
	mu    sync.Mutex
	calls int
	run   func(ctx context.Context, call int) (FetchResult, error)
}

func (f *fakeExecutor) FetchHTTPSForWorker(
	ctx context.Context, _, _, _, _, _, _ string,
) (FetchResult, error) {
	f.mu.Lock()
	f.calls++
	call := f.calls
	f.mu.Unlock()
	return f.run(ctx, call)
}

func newTestClaim() WorkerClaim {
	return WorkerClaim{
		RunID:        "run-test",
		TaskID:       "task-test",
		EngagementID: "eng-test",
		WorkerID:     "worker-test",
		LeaseToken:   "token-test",
	}
}

func setHeartbeatInterval(t *testing.T, d time.Duration) {
	t.Helper()
	previous := supervisorHeartbeatInterval
	supervisorHeartbeatInterval = d
	t.Cleanup(func() { supervisorHeartbeatInterval = previous })
}

func TestSupervisorHeartbeatsContinueDuringRequest(t *testing.T) {
	setHeartbeatInterval(t, 20*time.Millisecond)

	lifecycle := &fakeLifecycle{claim: newTestClaim(), budgetRemaining: 1}

	var heartbeatsDuringFetch int
	executor := &fakeExecutor{run: func(ctx context.Context, call int) (FetchResult, error) {
		if call > 1 {
			return FetchResult{}, ErrBudgetExhausted
		}
		deadline := time.After(2 * time.Second)
		for lifecycle.heartbeatCount() < 2 {
			select {
			case <-ctx.Done():
				return FetchResult{}, ctx.Err()
			case <-deadline:
				return FetchResult{}, errors.New("no heartbeat observed during fetch")
			case <-time.After(5 * time.Millisecond):
			}
		}
		heartbeatsDuringFetch = lifecycle.heartbeatCount()
		return FetchResult{StatusCode: 200}, nil
	}}

	if err := SuperviseTask(context.Background(), lifecycle, executor, "worker-test",
		"https://example.com/", 5*time.Second, time.Second); err != nil {
		t.Fatalf("supervise task: %v", err)
	}

	if heartbeatsDuringFetch < 2 {
		t.Fatalf("heartbeats during fetch = %d, want at least 2", heartbeatsDuringFetch)
	}
	ack, failed, completed, _ := lifecycle.state()
	if ack || failed || !completed {
		t.Fatalf("ack=%v failed=%v completed=%v, want completion", ack, failed, completed)
	}
}

func TestSupervisorCancellationCancelsActiveRequestBeforeAcknowledge(t *testing.T) {
	setHeartbeatInterval(t, 20*time.Millisecond)

	lifecycle := &fakeLifecycle{
		claim:                 newTestClaim(),
		budgetRemaining:       5,
		cancelAfterHeartbeats: 2,
	}

	var contextCanceled atomic.Bool
	var reservationFinalized atomic.Bool

	executor := &fakeExecutor{run: func(ctx context.Context, _ int) (FetchResult, error) {
		<-ctx.Done()
		contextCanceled.Store(true)

		// Simulate request reservation finalization, which must complete
		// before the supervisor acknowledges cancellation.
		time.Sleep(20 * time.Millisecond)
		reservationFinalized.Store(true)
		return FetchResult{}, ctx.Err()
	}}

	if err := SuperviseTask(context.Background(), lifecycle, executor, "worker-test",
		"https://example.com/", 5*time.Second, time.Second); err != nil {
		t.Fatalf("supervise task: %v", err)
	}

	if !contextCanceled.Load() {
		t.Fatal("active request context was not canceled by the cancellation signal")
	}
	if !reservationFinalized.Load() {
		t.Fatal("request reservation finalization did not complete")
	}

	ack, failed, completed, events := lifecycle.state()
	if !ack {
		t.Fatal("cancellation was not acknowledged")
	}
	if failed || completed {
		t.Fatalf("failed=%v completed=%v, want neither after cancellation", failed, completed)
	}

	// The acknowledgement must be the terminal transition after the fetch
	// returned and finalized.
	if len(events) == 0 || events[len(events)-1] != "acknowledged" {
		t.Fatalf("event order = %v, want acknowledgement last", events)
	}
}

func TestSupervisorHeartbeatsNeverOverlap(t *testing.T) {
	setHeartbeatInterval(t, 10*time.Millisecond)

	lifecycle := &fakeLifecycle{
		claim:           newTestClaim(),
		budgetRemaining: 1,
		heartbeatDelay:  25 * time.Millisecond,
	}

	executor := &fakeExecutor{run: func(ctx context.Context, call int) (FetchResult, error) {
		if call > 1 {
			return FetchResult{}, ErrBudgetExhausted
		}
		deadline := time.After(2 * time.Second)
		for lifecycle.heartbeatCount() < 2 {
			select {
			case <-ctx.Done():
				return FetchResult{}, ctx.Err()
			case <-deadline:
				return FetchResult{}, errors.New("no heartbeat observed during fetch")
			case <-time.After(5 * time.Millisecond):
			}
		}
		return FetchResult{StatusCode: 200}, nil
	}}

	if err := SuperviseTask(context.Background(), lifecycle, executor, "worker-test",
		"https://example.com/", 5*time.Second, time.Second); err != nil {
		t.Fatalf("supervise task: %v", err)
	}

	if got := lifecycle.maxConcurrentHeartbeats(); got != 1 {
		t.Fatalf("max concurrent heartbeats = %d, want 1", got)
	}
}

func TestSupervisorTypedBudgetExhaustionCompletes(t *testing.T) {
	setHeartbeatInterval(t, 20*time.Millisecond)

	lifecycle := &fakeLifecycle{claim: newTestClaim(), budgetRemaining: 5}
	executor := &fakeExecutor{run: func(_ context.Context, call int) (FetchResult, error) {
		if call > 1 {
			return FetchResult{}, ErrBudgetExhausted
		}
		return FetchResult{StatusCode: 200}, nil
	}}

	if err := SuperviseTask(context.Background(), lifecycle, executor, "worker-test",
		"https://example.com/", 5*time.Second, time.Second); err != nil {
		t.Fatalf("supervise task: %v", err)
	}

	ack, failed, completed, _ := lifecycle.state()
	if ack || failed || !completed {
		t.Fatalf("ack=%v failed=%v completed=%v, want completion after budget exhaustion", ack, failed, completed)
	}
}

func TestSupervisorZeroSuccessfulRequestsFailsClosed(t *testing.T) {
	setHeartbeatInterval(t, 20*time.Millisecond)

	lifecycle := &fakeLifecycle{claim: newTestClaim(), budgetRemaining: 5}
	executor := &fakeExecutor{run: func(_ context.Context, _ int) (FetchResult, error) {
		return FetchResult{}, ErrBudgetExhausted
	}}

	if err := SuperviseTask(context.Background(), lifecycle, executor, "worker-test",
		"https://example.com/", 5*time.Second, time.Second); err != nil {
		t.Fatalf("supervise task: %v", err)
	}

	ack, failed, completed, _ := lifecycle.state()
	if ack || !failed || completed {
		t.Fatalf("ack=%v failed=%v completed=%v, want failure with zero requests", ack, failed, completed)
	}
}
