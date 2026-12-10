// Package main implements sentinel-supervisor, a synthetic test worker that
// drives the Somas3c Sentinel worker lifecycle.
//
// IMPORTANT: run-synthetic is test infrastructure only. It is NOT a production
// execution or scanning interface.
//
//   - Network execution is disabled by default (execution_enabled = 0) and the
//     supervisor has no authority to grant or increase worker budgets. Only an
//     operator through sentinel-admin execution grant-budget may grant budget.
//   - Worker runs are created with request_budget = 0 and cannot perform HTTP
//     requests until an operator explicitly grants budget.
//   - Production hard-blocked address validation (hardBlockedIP) rejects
//     loopback addresses; the test-only loopback facility used by integration
//     tests is not available through normal production execution.
//   - Only loopback HTTPS targets (127.0.0.1 or ::1) are accepted; public and
//     private non-loopback targets, hostnames, and non-/ paths are rejected.
//
// The supervisor's role is to demonstrate the controlled worker lifecycle:
// claim -> await operator grant -> heartbeat -> execute guarded requests ->
// reserve/consume budget -> complete or fail -> audit verification. It never
// autonomously authorizes itself or increases its own budget.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"somas3c-sentinel/internal/store"
	"somas3c-sentinel/internal/supervisor"
)

const (
	workerLeaseDuration = 30 * time.Second
	heartbeatInterval   = 3 * time.Second
	shutdownGrace       = 3 * time.Second

	// Default maximum time the supervisor waits for an operator to grant a
	// request budget before giving up and recording a fail-closed outcome.
	defaultGrantWaitTimeout = 60 * time.Second
)

func main() {
	var err error

	// Private child mode. It accepts only a bounded sleep duration.
	if len(os.Args) >= 2 && os.Args[1] == "__synthetic-child" {
		err = runSyntheticChild(os.Args[2:])
	} else {
		err = runCLI(os.Args[1:])
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func runCLI(args []string) error {
	if len(args) == 0 || args[0] != "run-synthetic" {
		return errors.New(
			"usage: sentinel-supervisor run-synthetic --worker-id ID --duration 5s",
		)
	}

	fs := flag.NewFlagSet("run-synthetic", flag.ContinueOnError)
	workerID := fs.String("worker-id", "", "Synthetic worker identity")
	targetURL := fs.String("target-url", "", "Loopback HTTPS target URL (127.0.0.1 or ::1 only)")
	duration := fs.Duration("duration", 5*time.Second, "Synthetic workload duration")
	grantWaitTimeout := fs.Duration("grant-wait-timeout", defaultGrantWaitTimeout, "Maximum time to wait for an operator budget grant")

	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if strings.TrimSpace(*workerID) == "" {
		return errors.New("--worker-id is required")
	}
	if strings.TrimSpace(*targetURL) == "" {
		return errors.New("--target-url is required")
	}
	if err := validateLoopbackTargetURL(*targetURL); err != nil {
		return fmt.Errorf("invalid target-url: %w", err)
	}
	if *duration < time.Second || *duration > time.Minute {
		return errors.New("synthetic duration must be between 1 second and 1 minute")
	}
	if *grantWaitTimeout < time.Second || *grantWaitTimeout > 10*time.Minute {
		return errors.New("grant-wait-timeout must be between 1 second and 10 minutes")
	}

	dbPath := os.Getenv("SENTINEL_DB")
	if dbPath == "" {
		dbPath = "data/sentinel.db"
	}

	s, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer s.Close()

	ctx, cancel := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer cancel()

	adapter := &storeAdapter{Store: s}
	return supervisor.SuperviseTask(ctx, adapter, adapter, *workerID, *targetURL, *duration, *grantWaitTimeout)
}

// storeAdapter adapts *store.Store to the supervisor.WorkerLifecycle and
// supervisor.RequestExecutor interfaces. It owns resolver and transport
// configuration; neither leaks into the supervisor package.
type storeAdapter struct {
	*store.Store
}

func (a *storeAdapter) ClaimNextTask(ctx context.Context, workerID, workerType, workerVersion string, leaseDuration time.Duration) (supervisor.WorkerClaim, error) {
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

func (a *storeAdapter) HeartbeatWorker(ctx context.Context, workerID, runID, token string, leaseDuration time.Duration) (supervisor.WorkerHeartbeatResult, error) {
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

func (a *storeAdapter) GetWorkerRunBudgetStatus(ctx context.Context, runID string) (supervisor.BudgetGrantStatus, error) {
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

func (a *storeAdapter) AcknowledgeWorkerCancellation(ctx context.Context, workerID, runID, token, message string) error {
	return a.Store.AcknowledgeWorkerCancellation(ctx, workerID, runID, token, message)
}

func (a *storeAdapter) RequestTaskCancellation(ctx context.Context, actor, taskID, reason string) error {
	return a.Store.RequestTaskCancellation(ctx, actor, taskID, reason)
}

func (a *storeAdapter) FailWorkerRun(ctx context.Context, workerID, runID, token string, exitCode int, reason string) error {
	return a.Store.FailWorkerRun(ctx, workerID, runID, token, exitCode, reason)
}

func (a *storeAdapter) CompleteWorkerRun(ctx context.Context, workerID, runID, token, summary string) error {
	return a.Store.CompleteWorkerRun(ctx, workerID, runID, token, summary)
}

func (a *storeAdapter) FetchHTTPSForWorker(ctx context.Context, workerID, runID, leaseToken, engagementID, rawURL, method string) (supervisor.FetchResult, error) {
	result, err := a.Store.FetchHTTPSForWorker(ctx, workerID, runID, leaseToken, engagementID, rawURL, method)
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

// mapFetchError translates store-level request failures into the supervisor's
// typed error categories. The supervisor package does not import the store, so
// the execution adapter owns this mapping.
func mapFetchError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, store.ErrWorkerRequestBudgetExhausted):
		return fmt.Errorf("%w: %v", supervisor.ErrBudgetExhausted, err)
	case errors.Is(err, store.ErrWorkerLeaseExpired):
		return fmt.Errorf("%w: %v", supervisor.ErrLeaseExpired, err)
	case errors.Is(err, store.ErrWorkerRunInactive):
		return fmt.Errorf("%w: %v", supervisor.ErrWorkerRunInactive, err)
	case errors.Is(err, store.ErrNoActiveBudgetGrant):
		return fmt.Errorf("%w: %v", supervisor.ErrNoActiveBudgetGrant, err)
	case errors.Is(err, store.ErrCancellationPending):
		return fmt.Errorf("%w: %v", supervisor.ErrCancellationPending, err)
	case errors.Is(err, store.ErrInvalidWorkerLease):
		return fmt.Errorf("%w: %v", supervisor.ErrWorkerRunInactive, err)
	default:
		return err
	}
}

// validateLoopbackTargetURL enforces that the synthetic target is a loopback
// HTTPS address only. Hostnames are rejected because they may resolve to
// non-loopback addresses. Public and private non-loopback IPs are rejected.
func validateLoopbackTargetURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("invalid target-url")
	}
	if u.Scheme != "https" {
		return errors.New("target-url must use https")
	}
	if u.Opaque != "" || u.User != nil || u.Host == "" {
		return errors.New("invalid target-url host")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("target-url host is required")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("target-url must be a literal loopback IP address, not a hostname")
	}
	if !ip.IsLoopback() {
		return errors.New("target-url must be a loopback address (127.0.0.1 or ::1)")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("target-url path must be /")
	}
	return nil
}

func failClaim(
	s *store.Store,
	claim store.WorkerClaim,
	exitCode int,
	reason string,
) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return s.FailWorkerRun(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		exitCode,
		reason,
	)
}

func stopSyntheticChild(child *exec.Cmd, waitCh <-chan error) {
	if child == nil || child.Process == nil {
		return
	}

	// Stop the process group, not only the immediate child.
	_ = syscall.Kill(-child.Process.Pid, syscall.SIGTERM)

	timer := time.NewTimer(shutdownGrace)
	defer timer.Stop()

	select {
	case <-waitCh:
		return
	case <-timer.C:
		_ = syscall.Kill(-child.Process.Pid, syscall.SIGKILL)
		<-waitCh
	}
}

func runSyntheticChild(args []string) error {
	fs := flag.NewFlagSet("synthetic-child", flag.ContinueOnError)
	duration := fs.Duration("duration", 5*time.Second, "Synthetic workload duration")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected child arguments")
	}
	if *duration < time.Second || *duration > time.Minute {
		return errors.New("child duration outside permitted test range")
	}

	fmt.Println("Synthetic worker started. No network or security tools available.")

	timer := time.NewTimer(*duration)
	defer timer.Stop()
	<-timer.C

	fmt.Println("Synthetic worker finished.")
	return nil
}
