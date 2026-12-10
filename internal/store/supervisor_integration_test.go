package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

// ipTestTLSConfigs generates a server certificate valid for the literal IP
// 1.1.1.1 (IP SAN) and a client config that trusts it. This lets the
// supervisor integration test exercise the real FetchHTTPSForWorker path
// against an ephemeral local HTTPS server without weakening certificate
// verification or reaching any public target.
func ipTestTLSConfigs(t *testing.T, ip string) (*tls.Config, *tls.Config) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: ip},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP(ip)},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}
	clientTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
	}

	return serverTLS, clientTLS
}

// startIPTLSServer starts an ephemeral local TLS server on loopback serving a
// certificate valid for 127.0.0.1. The server address is returned so tests can
// build the authorized scope and target URL. Production hard-blocked address
// validation still blocks loopback; tests opt in via Store.testOnlyAllowLoopback.
func startIPTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *tls.Config) {
	t.Helper()

	serverTLS, clientTLS := ipTestTLSConfigs(t, "127.0.0.1")
	server := httptest.NewUnstartedServer(handler)
	server.TLS = serverTLS
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, clientTLS
}

// integrationRuntimeEngagement creates an active engagement with an approved
// authorization and an approved IP scope for 1.1.1.1 on the given port. It
// also enables execution and claims a worker run, then grants the requested
// budget through the operator API (simulating sentinel-admin).
func integrationRuntimeEngagement(
	t *testing.T,
	server *httptest.Server,
	grantBudget int,
) (*Store, string, WorkerClaim) {
	t.Helper()

	ctx := context.Background()
	s := openTestStore(t)

	engagementID := createActiveRuntimeEngagement(t, s)
	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	// Authorize the loopback IP 127.0.0.1 on the test server port.
	_, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split server address: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse server port: %v", err)
	}

	scopeID, err := s.AddScopeAsset(ctx, "integration-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "ip",
		Value:        "127.0.0.1",
		Ports:        []int{port},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "integration-approver", scopeID); err != nil {
		t.Fatal(err)
	}

	authID := authorizationIDFor(t, s, engagementID)

	_ = createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	claim, err := s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}

	if _, err := s.HeartbeatWorker(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, time.Minute,
	); err != nil {
		t.Fatal(err)
	}

	// Opt the test store into loopback gate access. Production stores never
	// set this, so production hard-blocked address validation is unchanged.
	s.testOnlyAllowLoopback = true

	if grantBudget > 0 {
		// Set the engagement cap to the granted amount so the grant is
		// accepted by the cumulative-allocation check.
		if err := s.SetEngagementRequestBudgetCap(ctx, "integration-operator", engagementID, grantBudget); err != nil {
			t.Fatalf("set engagement cap: %v", err)
		}
		if err := s.GrantWorkerRunBudget(ctx, "integration-operator", claim.RunID, grantBudget); err != nil {
			t.Fatalf("grant budget: %v", err)
		}
	}

	return s, engagementID, claim
}

func integrationFetch(
	t *testing.T,
	s *Store,
	claim WorkerClaim,
	server *httptest.Server,
	clientTLS *tls.Config,
) FetchResult {
	t.Helper()

	ctx := context.Background()
	_, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split server address: %v", err)
	}

	result, err := s.fetchHTTPSForWorkerWithDialer(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		claim.EngagementID,
		"https://127.0.0.1:"+portStr+"/",
		"GET",
		nil,
		localOnlyTestDialer(server),
		clientTLS,
	)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	return result
}

func TestSupervisorClaimStartsWithZeroBudget(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if claim.RequestBudget != 0 {
		t.Fatalf("initial request budget = %d, want 0", claim.RequestBudget)
	}

	var budget, used int
	if err := s.db.QueryRowContext(ctx, `
		SELECT request_budget, requests_used FROM worker_runs WHERE id = ?
	`, claim.RunID).Scan(&budget, &used); err != nil {
		t.Fatal(err)
	}
	if budget != 0 || used != 0 {
		t.Fatalf("counters = %d/%d, want 0/0", budget, used)
	}

	_ = taskID
	_ = engagementID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorRejectsRequestBeforeGrant(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	// No grant has been issued: every reservation is rejected.
	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("reserve before grant error = %v, want budget exhausted", err)
	}

	_ = taskID
	_ = engagementID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorGrantEnablesPermittedRequests(t *testing.T) {
	server, clientTLS := startIPTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("integration-ok"))
		},
	))

	s, _, claim := integrationRuntimeEngagement(t, server, 2)
	ctx := context.Background()

	// Two permitted requests.
	result1 := integrationFetch(t, s, claim, server, clientTLS)
	if result1.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d, want 200", result1.StatusCode)
	}
	result2 := integrationFetch(t, s, claim, server, clientTLS)
	if result2.StatusCode != http.StatusOK {
		t.Fatalf("second status = %d, want 200", result2.StatusCode)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.RequestsConsumed != 2 {
		t.Fatalf("consumed = %d, want 2", status.RequestsConsumed)
	}
	if status.RemainingRequests != 0 {
		t.Fatalf("remaining = %d, want 0", status.RemainingRequests)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorExhaustedBudgetRejectsFurtherRequests(t *testing.T) {
	server, clientTLS := startIPTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	))

	s, _, claim := integrationRuntimeEngagement(t, server, 1)
	ctx := context.Background()

	integrationFetch(t, s, claim, server, clientTLS)

	status := budgetStatus(t, s, claim.RunID)
	if status.RemainingRequests != 0 {
		t.Fatalf("remaining = %d, want 0 after exhaustion", status.RemainingRequests)
	}

	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("reserve after exhaustion error = %v, want budget exhausted", err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorRevocationPreventsReservations(t *testing.T) {
	server, clientTLS := startIPTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	))

	s, _, claim := integrationRuntimeEngagement(t, server, 2)
	ctx := context.Background()

	integrationFetch(t, s, claim, server, clientTLS)

	if err := s.RevokeWorkerRunBudget(
		ctx, "integration-operator", claim.RunID, "integration revocation test",
	); err != nil {
		t.Fatal(err)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.GrantStatus != "revoked" {
		t.Fatalf("grant status = %q, want revoked", status.GrantStatus)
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

func TestSupervisorKillSwitchStopsRequests(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetEngagementRequestBudgetCap(ctx, "integration-operator", engagementID, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantWorkerRunBudget(ctx, "integration-operator", claim.RunID, 2); err != nil {
		t.Fatal(err)
	}

	second := openSecondTestStore(t, s)
	if err := second.ActivateKillSwitch(
		ctx, "integration-operator", "integration kill switch test",
	); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerRunInactive) {
		t.Fatalf("reserve during kill switch error = %v, want worker run inactive (cancelled by kill switch)", err)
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

	_ = taskID
	_ = engagementID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorCancellationAcknowledged(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetEngagementRequestBudgetCap(ctx, "integration-operator", engagementID, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantWorkerRunBudget(ctx, "integration-operator", claim.RunID, 1); err != nil {
		t.Fatal(err)
	}

	if err := s.RequestTaskCancellation(
		ctx, "integration-operator", claim.TaskID, "integration cancellation test",
	); err != nil {
		t.Fatal(err)
	}

	if err := s.AcknowledgeWorkerCancellation(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken,
		"integration cancellation acknowledged",
	); err != nil {
		t.Fatal(err)
	}

	var runStatus string
	if err := s.db.QueryRowContext(ctx, `
		SELECT status FROM worker_runs WHERE id = ?
	`, claim.RunID).Scan(&runStatus); err != nil {
		t.Fatal(err)
	}
	if runStatus != "cancelled" {
		t.Fatalf("run status = %q, want cancelled", runStatus)
	}

	_ = taskID
	_ = engagementID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorLeaseExpiryPreventsRequests(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetEngagementRequestBudgetCap(ctx, "integration-operator", engagementID, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantWorkerRunBudget(ctx, "integration-operator", claim.RunID, 1); err != nil {
		t.Fatal(err)
	}

	expiredAt := timestamp(time.Now().UTC().Add(-time.Hour))
	if _, err := s.db.ExecContext(ctx, `
		UPDATE worker_runs SET lease_expires_at = ? WHERE id = ?
	`, expiredAt, claim.RunID); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.reserveWorkerRequest(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
	); !errors.Is(err, ErrWorkerLeaseExpired) {
		t.Fatalf("reserve with expired lease error = %v, want lease expired", err)
	}

	_ = taskID
	_ = engagementID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorConcurrentWorkersCannotOverspend(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)

	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	// Two distinct queued tasks so two workers can claim simultaneously.
	taskID1 := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)
	taskID2 := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	claim1, err := s.ClaimNextTask(
		ctx, "integration-worker-1", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	claim2, err := s.ClaimNextTask(
		ctx, "integration-worker-2", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Engagement cap must cover both grants (cumulative allocation check).
	if err := s.SetEngagementRequestBudgetCap(ctx, "integration-operator", engagementID, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantWorkerRunBudget(ctx, "integration-operator", claim1.RunID, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantWorkerRunBudget(ctx, "integration-operator", claim2.RunID, 1); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0

	reserve := func(claim WorkerClaim) {
		defer wg.Done()
		if _, _, err := s.reserveWorkerRequest(
			ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, claim.EngagementID,
		); err == nil {
			mu.Lock()
			successes++
			mu.Unlock()
		}
	}

	wg.Add(2)
	go reserve(claim1)
	go reserve(claim2)
	wg.Wait()

	if successes != 2 {
		t.Fatalf("successes = %d, want 2 (each worker spends its own grant)", successes)
	}

	// A third reservation against either exhausted run must fail.
	if _, _, err := s.reserveWorkerRequest(
		ctx, claim1.WorkerID, claim1.RunID, claim1.LeaseToken, claim1.EngagementID,
	); !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("reserve claim1 after exhaustion error = %v, want budget exhausted", err)
	}

	_ = taskID1
	_ = taskID2
	_ = engagementID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorCompletionPreservesAudit(t *testing.T) {
	server, clientTLS := startIPTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	))

	s, _, claim := integrationRuntimeEngagement(t, server, 1)
	ctx := context.Background()

	integrationFetch(t, s, claim, server, clientTLS)

	if err := s.CompleteWorkerRun(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, "integration completion",
	); err != nil {
		t.Fatal(err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}

	status := budgetStatus(t, s, claim.RunID)
	if status.CumulativeAllocation != 1 {
		t.Fatalf("cumulative after completion = %d, want 1", status.CumulativeAllocation)
	}
}

func TestSupervisorFailurePreservesAudit(t *testing.T) {
	server, clientTLS := startIPTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		},
	))

	s, _, claim := integrationRuntimeEngagement(t, server, 1)
	ctx := context.Background()

	integrationFetch(t, s, claim, server, clientTLS)

	if err := s.FailWorkerRun(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken, 1,
		"integration failure test",
	); err != nil {
		t.Fatal(err)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestSupervisorShutdownDoesNotRequeue(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	taskID := createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	if err := s.SetExecutionEnabled(ctx, "integration-operator", true); err != nil {
		t.Fatal(err)
	}

	claim, err := s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate supervisor shutdown: request cancellation and acknowledge it,
	// without requeuing.
	if err := s.RequestTaskCancellation(
		ctx, "integration-operator", claim.TaskID, "integration shutdown test",
	); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeWorkerCancellation(
		ctx, claim.WorkerID, claim.RunID, claim.LeaseToken,
		"integration shutdown acknowledged",
	); err != nil {
		t.Fatal(err)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "cancelled" {
		t.Fatalf("task status = %q, want cancelled (not requeued)", task.Status)
	}

	_ = engagementID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestExecutionDisabledUnlessExplicitlyEnabled(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	control, err := s.GetExecutionControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if control.ExecutionEnabled {
		t.Fatal("execution enabled by default, want disabled")
	}
	if control.KillSwitchActive {
		t.Fatal("kill switch active by default, want inactive")
	}

	engagementID := createActiveRuntimeEngagement(t, s)
	authID := authorizationIDFor(t, s, engagementID)
	scopeID := scopeIDFor(t, s, engagementID)
	createQueuedExecutionTask(t, s, engagementID, authID, scopeID)

	_, err = s.ClaimNextTask(
		ctx, "integration-worker", "synthetic", "1.0.0", time.Minute,
	)
	if !errors.Is(err, ErrExecutionDisabled) {
		t.Fatalf("claim error = %v, want ErrExecutionDisabled", err)
	}

	_ = engagementID
	_ = authID
	_ = scopeID

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}
