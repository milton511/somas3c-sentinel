//go:build integration

// Integration tests for the supervisor orchestration reaching the real
// FetchHTTPSForWorker path against an ephemeral local HTTPS server.
//
// These tests are build-tagged 'integration' so test-only privileges
// (loopback gate access, test TLS configuration) never enter the ordinary
// production build. They reuse the untagged helpers in
// supervisor_integration_test.go (same package), which set up an active
// engagement, authorization, scope, execution enablement, claim, heartbeat,
// budget grant, and set Store.testOnlyAllowLoopback = true.
//
// No production API is modified: testOnlyAllowLoopback is accessed directly
// within package store (no exported setter), and FetchHTTPSForWorker's public
// signature is unchanged.

package store

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// TestStoreEndToEndOrchestration exercises the complete controlled worker
// lifecycle through the real FetchHTTPSForWorker path:
//
//	claim (zero budget) -> operator grant -> heartbeat -> grant detection ->
//	HTTPS request (reservation consumption) -> completion -> audit verification.
//
// It uses only temporary databases, a local HTTPS server with a generated and
// explicitly trusted test certificate, and deterministic sequential execution
// (no timing-based sleeps).
func TestStoreEndToEndOrchestration(t *testing.T) {
	server, clientTLS := startIPTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("e2e-ok"))
		},
	))

	ctx := context.Background()
	// grantBudget = 0 so the helper does not pre-grant; we assert the
	// zero-budget claim state first, then grant explicitly below.
	s, engagementID, claim := integrationRuntimeEngagement(t, server, 0)

	// 1. Claim produced a zero-budget worker run.
	if claim.RequestBudget != 0 {
		t.Fatalf("initial request budget = %d, want 0", claim.RequestBudget)
	}
	status := budgetStatus(t, s, claim.RunID)
	if status.EffectiveLimit != 0 || status.RemainingRequests != 0 ||
		status.GrantStatus != "none" {
		t.Fatalf("initial budget status = %+v, want zero budget", status)
	}

	// 2. Operator grant: set the engagement cap, then grant budget to the run.
	if err := s.SetEngagementRequestBudgetCap(ctx, "e2e-operator", engagementID, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantWorkerRunBudget(ctx, "e2e-operator", claim.RunID, 2); err != nil {
		t.Fatal(err)
	}

	// 3-4. Grant detection confirms remaining budget > 0; the heartbeat in the
	// helper keeps the lease alive.
	status = budgetStatus(t, s, claim.RunID)
	if status.GrantedBudget != 2 || status.EffectiveLimit != 2 ||
		status.RemainingRequests != 2 || status.GrantStatus != "active" {
		t.Fatalf("budget status after grant = %+v, want granted/effective/remaining=2 active",
			status)
	}

	// 5. Execute permitted requests through the real guarded fetch path; each
	// consumes one unit of budget (reservation).
	result1 := integrationFetch(t, s, claim, server, clientTLS)
	if result1.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d, want 200", result1.StatusCode)
	}
	result2 := integrationFetch(t, s, claim, server, clientTLS)
	if result2.StatusCode != http.StatusOK {
		t.Fatalf("second status = %d, want 200", result2.StatusCode)
	}

	// Budget consumed exactly, none remaining.
	status = budgetStatus(t, s, claim.RunID)
	if status.RequestsConsumed != 2 {
		t.Fatalf("consumed = %d, want 2", status.RequestsConsumed)
	}
	if status.RemainingRequests != 0 {
		t.Fatalf("remaining = %d, want 0", status.RemainingRequests)
	}

	// A further reservation is refused once budget is exhausted.
	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("reserve after exhaustion error = %v, want budget exhausted", err)
	}

	// 6. Complete the run; the audit chain must remain intact.
	if err := s.CompleteWorkerRun(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, "e2e completion",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	status = budgetStatus(t, s, claim.RunID)
	if status.CumulativeAllocation != 2 {
		t.Fatalf("cumulative allocation after completion = %d, want 2",
			status.CumulativeAllocation)
	}
}

// TestSupervisorZeroBudgetCannotFetch confirms that a claimed worker run with
// zero budget cannot reach the FetchHTTPSForWorker path: the first reservation
// is rejected with ErrWorkerRequestBudgetExhausted and no request is made.
func TestSupervisorZeroBudgetCannotFetch(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	if err := s.SetExecutionEnabled(ctx, "e2e-operator", true); err != nil {
		t.Fatal(err)
	}
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	_ = createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	claim, err := s.ClaimNextTask(
		ctx, "e2e-zero-worker", "synthetic", "1.0.0", time.Minute,
	)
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
