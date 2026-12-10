package store

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func openSecondTestStore(t *testing.T, first *Store) *Store {
	t.Helper()

	second, err := Open(first.Path())
	if err != nil {
		t.Fatalf("Open second store: %v", err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Errorf("close second store: %v", err)
		}
	})
	return second
}

func authorizationIDFor(t *testing.T, s *Store, engagementID string) string {
	t.Helper()

	var id string
	if err := s.db.QueryRowContext(context.Background(),
		"SELECT id FROM authorizations WHERE engagement_id = ?",
		engagementID,
	).Scan(&id); err != nil {
		t.Fatalf("lookup authorization: %v", err)
	}
	return id
}

func scopeIDFor(t *testing.T, s *Store, engagementID string) string {
	t.Helper()

	var id string
	if err := s.db.QueryRowContext(context.Background(),
		"SELECT id FROM scope_assets WHERE engagement_id = ?",
		engagementID,
	).Scan(&id); err != nil {
		t.Fatalf("lookup scope: %v", err)
	}
	return id
}

func newGateTestEnvironment(t *testing.T) (*Store, string) {
	t.Helper()

	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)
	return s, engagementID
}

func authorizeGateTestPlan(t *testing.T, s *Store, engagementID string) DialPlan {
	t.Helper()

	plan, err := s.AuthorizeURL(
		context.Background(),
		engagementID,
		"https://example.com/",
		fakeResolver{"example.com": {fakeIP("1.1.1.1")}},
	)
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}
	return plan
}

func assertGateBlocked(t *testing.T, err error) {
	t.Helper()

	if err == nil {
		t.Fatal("expected the final execution gate to reject the connection")
	}
	var blocked *policyGateBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("error = %v, want policyGateBlockedError", err)
	}
}

func runGateProbe(
	t *testing.T,
	s *Store,
	plan DialPlan,
	candidate string,
) (error, bool) {
	t.Helper()
	return runGateProbeContext(context.Background(), t, s, plan, candidate)
}

func runGateProbeContext(
	ctx context.Context,
	t *testing.T,
	s *Store,
	plan DialPlan,
	candidate string,
) (error, bool) {
	t.Helper()

	addr, err := netip.ParseAddr(candidate)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", candidate, err)
	}

	port := int(plan.Port)
	dialCalled := false
	_, gateErr := s.dialWithPolicyGate(
		ctx,
		plan,
		plan.Hostname,
		port,
		addr,
		nil,
		"tcp",
		net.JoinHostPort(candidate, strconv.Itoa(port)),
		func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("synthetic gate-probe dial must not run")
		},
	)
	return gateErr, dialCalled
}

func holdImmediateLock(t *testing.T, s *Store) func() {
	t.Helper()

	conn, err := s.gateDB.Conn(context.Background())
	if err != nil {
		t.Fatalf("acquire gate connection: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		_ = conn.Close()
		t.Fatalf("hold BEGIN IMMEDIATE: %v", err)
	}

	return func() {
		if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
			t.Errorf("release immediate lock: %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Errorf("close lock connection: %v", err)
		}
	}
}

func TestFinalGateRejectsPolicyChangesBeforeDial(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, s *Store, engagementID string)
		wantIs error
		want   string
	}{
		{
			name: "revoked authorization",
			mutate: func(t *testing.T, s *Store, engagementID string) {
				if err := s.RevokeAuthorization(
					context.Background(),
					"gate-test",
					authorizationIDFor(t, s, engagementID),
					"revoked before final gate",
				); err != nil {
					t.Fatal(err)
				}
			},
			want: "authorization is no longer active",
		},
		{
			name: "revoked scope",
			mutate: func(t *testing.T, s *Store, engagementID string) {
				if err := s.RevokeScopeAsset(
					context.Background(),
					"gate-test",
					scopeIDFor(t, s, engagementID),
					"scope revoked before final gate",
				); err != nil {
					t.Fatal(err)
				}
			},
			want: "no longer approved",
		},
		{
			name: "execution disabled",
			mutate: func(t *testing.T, s *Store, _ string) {
				if err := s.SetExecutionEnabled(
					context.Background(), "gate-test", false,
				); err != nil {
					t.Fatal(err)
				}
			},
			wantIs: ErrExecutionDisabled,
		},
		{
			name: "kill switch activated",
			mutate: func(t *testing.T, s *Store, _ string) {
				if err := s.ActivateKillSwitch(
					context.Background(),
					"gate-test",
					"kill switch before final gate",
				); err != nil {
					t.Fatal(err)
				}
			},
			wantIs: ErrKillSwitchActive,
		},
		{
			name: "engagement paused",
			mutate: func(t *testing.T, s *Store, engagementID string) {
				if err := s.PauseEngagement(
					context.Background(), "gate-test", engagementID,
				); err != nil {
					t.Fatal(err)
				}
			},
			want: "engagement is no longer active",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first, engagementID := newGateTestEnvironment(t)
			second := openSecondTestStore(t, first)

			plan := authorizeGateTestPlan(t, first, engagementID)
			tc.mutate(t, second, engagementID)

			gateErr, dialCalled := runGateProbe(t, first, plan, "1.1.1.1")
			assertGateBlocked(t, gateErr)
			if dialCalled {
				t.Fatal("dial ran after the policy change")
			}
			if tc.wantIs != nil && !errors.Is(gateErr, tc.wantIs) {
				t.Fatalf("error = %v, want %v", gateErr, tc.wantIs)
			}
			if tc.want != "" && !strings.Contains(gateErr.Error(), tc.want) {
				t.Fatalf("error = %v, want text %q", gateErr, tc.want)
			}
			if _, err := first.VerifyAuditChain(context.Background()); err != nil {
				t.Fatalf("audit chain failed after blocked gate: %v", err)
			}
		})
	}
}

func TestFinalGateRejectsExpiredPlan(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	plan := authorizeGateTestPlan(t, first, engagementID)
	plan.ValidUntil = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)

	gateErr, dialCalled := runGateProbe(t, first, plan, "1.1.1.1")
	assertGateBlocked(t, gateErr)
	if dialCalled {
		t.Fatal("dial ran for an expired connection plan")
	}
	if !strings.Contains(gateErr.Error(), "expired") {
		t.Fatalf("error = %v, want expiry rejection", gateErr)
	}
}

func TestFinalGateRejectsCandidateOutsidePinnedPlan(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	plan := authorizeGateTestPlan(t, first, engagementID)

	gateErr, dialCalled := runGateProbe(t, first, plan, "8.8.8.8")
	assertGateBlocked(t, gateErr)
	if dialCalled {
		t.Fatal("dial ran for a candidate outside the pinned plan")
	}
	if !strings.Contains(gateErr.Error(), "pinned address list") {
		t.Fatalf("error = %v, want pinned-address rejection", gateErr)
	}
}

func TestFinalGateHoldsLockUntilDialReturns(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)
	authID := authorizationIDFor(t, first, engagementID)

	dialEntered := make(chan struct{})
	releaseDial := make(chan struct{})
	dial := func(context.Context, string, string) (net.Conn, error) {
		close(dialEntered)
		<-releaseDial
		return nil, errors.New("synthetic dial stop after gate-ordering test")
	}

	fetchDone := make(chan error, 1)
	go func() {
		_, err := first.fetchHTTPSWithDialer(
			context.Background(),
			engagementID,
			"https://example.com/",
			"GET",
			fakeResolver{"example.com": {fakeIP("1.1.1.1")}},
			dial,
		)
		fetchDone <- err
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("fetch never reached the gated dial")
	}

	mutationDone := make(chan error, 1)
	go func() {
		mutationDone <- second.RevokeAuthorization(
			context.Background(),
			"gate-ordering-test",
			authID,
			"revoked while the final gate was held",
		)
	}()

	select {
	case err := <-mutationDone:
		t.Fatalf("policy mutation committed while the final gate held its lock: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(releaseDial)

	select {
	case err := <-mutationDone:
		if err != nil {
			t.Fatalf("mutation after gate release: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mutation did not complete after the final gate released")
	}

	select {
	case err := <-fetchDone:
		if err == nil {
			t.Fatal("fetch unexpectedly succeeded after the synthetic dial failure")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fetch did not return after the dial was released")
	}

	var status string
	if err := first.db.QueryRowContext(context.Background(),
		"SELECT status FROM authorizations WHERE id = ?", authID,
	).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" {
		t.Fatalf("authorization status = %q, want revoked", status)
	}
	if _, err := first.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain failed after gate-ordering test: %v", err)
	}
}

func TestFinalGatePreventsUncommittedKillSwitch(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)

	dialEntered := make(chan struct{})
	releaseDial := make(chan struct{})
	dial := func(context.Context, string, string) (net.Conn, error) {
		close(dialEntered)
		<-releaseDial
		return nil, errors.New("synthetic dial stop after kill-switch test")
	}

	fetchDone := make(chan error, 1)
	go func() {
		_, err := first.fetchHTTPSWithDialer(
			context.Background(),
			engagementID,
			"https://example.com/",
			"GET",
			fakeResolver{"example.com": {fakeIP("1.1.1.1")}},
			dial,
		)
		fetchDone <- err
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("fetch never reached the gated dial")
	}

	mutationCtx, mutationCancel := context.WithTimeout(
		context.Background(), 150*time.Millisecond,
	)
	defer mutationCancel()
	if err := second.ActivateKillSwitch(
		mutationCtx, "gate-timeout-test", "must not appear successful",
	); err == nil {
		t.Fatal("kill switch reported success while the final gate held its lock")
	}

	control, err := first.GetExecutionControl(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if control.KillSwitchActive {
		t.Fatal("an uncommitted kill switch became visible")
	}

	close(releaseDial)
	select {
	case err := <-fetchDone:
		if err == nil {
			t.Fatal("fetch unexpectedly succeeded after the synthetic dial failure")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fetch did not return after the dial was released")
	}
}

func TestFinalGateDeadlineWhileOtherWriterHoldsLock(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)
	plan := authorizeGateTestPlan(t, first, engagementID)
	release := holdImmediateLock(t, second)
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	gateErr, dialCalled := runGateProbeContext(ctx, t, first, plan, "1.1.1.1")
	assertGateBlocked(t, gateErr)
	if dialCalled {
		t.Fatal("dial ran while the final gate could not acquire its lock")
	}
	if !errors.Is(gateErr, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context deadline exceeded", gateErr)
	}
}

func TestFinalGateBusyTimeoutWhileOtherWriterHoldsLock(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)
	plan := authorizeGateTestPlan(t, first, engagementID)

	if _, err := first.gateDB.ExecContext(
		context.Background(), "PRAGMA busy_timeout = 100",
	); err != nil {
		t.Fatalf("lower gate busy timeout: %v", err)
	}
	defer func() {
		if _, err := first.gateDB.ExecContext(
			context.Background(), "PRAGMA busy_timeout = 5000",
		); err != nil {
			t.Errorf("restore gate busy timeout: %v", err)
		}
	}()

	release := holdImmediateLock(t, second)
	defer release()

	started := time.Now()
	gateErr, dialCalled := runGateProbeContext(
		context.Background(), t, first, plan, "1.1.1.1",
	)
	assertGateBlocked(t, gateErr)
	if dialCalled {
		t.Fatal("dial ran while the final gate could not acquire its lock")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("busy-timeout rejection took %s, want a bounded error", elapsed)
	}
	if !strings.Contains(strings.ToLower(gateErr.Error()), "database is locked") {
		t.Fatalf("error = %v, want a database-locked error", gateErr)
	}
}

func TestFinalGateCancellationWhileOtherWriterHoldsLock(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)
	plan := authorizeGateTestPlan(t, first, engagementID)
	release := holdImmediateLock(t, second)
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	candidate, err := netip.ParseAddr("1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	port := int(plan.Port)
	destination := net.JoinHostPort("1.1.1.1", strconv.Itoa(port))

	type probeResult struct {
		err        error
		dialCalled bool
	}
	probeDone := make(chan probeResult, 1)
	go func() {
		dialCalled := false
		_, gateErr := first.dialWithPolicyGate(
			ctx, plan, plan.Hostname, port, candidate, nil,
			"tcp", destination,
			func(context.Context, string, string) (net.Conn, error) {
				dialCalled = true
				return nil, errors.New("dial must not run while the gate is locked")
			},
		)
		probeDone <- probeResult{err: gateErr, dialCalled: dialCalled}
	}()

	// The competing writer holds SQLite's writer lock, so the gate must be
	// waiting in BeginTx. Cancellation has to interrupt that wait.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case result := <-probeDone:
		assertGateBlocked(t, result.err)
		if result.dialCalled {
			t.Fatal("dial ran while the final gate could not acquire its lock")
		}
		if !errors.Is(result.err, context.Canceled) {
			t.Fatalf("error = %v, want context canceled", result.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("final gate did not return promptly after cancellation")
	}
}

func TestFinalGateCommitFailureClosesUncommittedConnection(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	plan := authorizeGateTestPlan(t, first, engagementID)

	candidate, err := netip.ParseAddr("1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer server.Close()

	// Cancelling the transaction context from inside the synthetic dial makes
	// the post-dial Commit deterministic while leaving the dial itself
	// successful. The gate must close the already-connected socket.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dialCalled := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalled = true
		cancel()
		return client, nil
	}

	port := int(plan.Port)
	_, gateErr := first.dialWithPolicyGate(
		ctx,
		plan,
		plan.Hostname,
		port,
		candidate,
		nil,
		"tcp",
		net.JoinHostPort("1.1.1.1", strconv.Itoa(port)),
		dial,
	)
	if !dialCalled {
		t.Fatal("dial was never reached")
	}
	assertGateBlocked(t, gateErr)
	if !strings.Contains(gateErr.Error(), "commit final execution gate") {
		t.Fatalf("error = %v, want a final-gate commit failure", gateErr)
	}

	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("set pipe read deadline: %v", err)
		}
		return
	}
	buf := make([]byte, 1)
	if _, readErr := server.Read(buf); readErr == nil {
		t.Fatal("uncommitted connection remained open after the gate commit failed")
	}
}

func TestFinalGateReleasesLockAfterDialFailure(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)

	dialCalls := 0
	_, err := first.fetchHTTPSWithDialer(
		context.Background(),
		engagementID,
		"https://example.com/",
		"GET",
		fakeResolver{"example.com": {fakeIP("1.1.1.1")}},
		func(context.Context, string, string) (net.Conn, error) {
			dialCalls++
			return nil, errors.New("synthetic dial failure before commit")
		},
	)
	if err == nil {
		t.Fatal("fetch unexpectedly succeeded after a dial failure")
	}
	if dialCalls != 1 {
		t.Fatalf("dial calls = %d, want 1", dialCalls)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := second.SetExecutionEnabled(ctx, "gate-rollback-test", true); err != nil {
		t.Fatalf("final gate lock leaked after a dial failure: %v", err)
	}
	if _, err := first.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain failed after dial-failure rollback: %v", err)
	}
}

func TestFinalGateCommitsAfterSuccessfulDial(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)

	serverTLS, clientTLS := localTestTLSConfigs(t, "example.com")
	server := startLocalTLSServer(t, serverTLS, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	))

	result, err := first.fetchHTTPSWithTestTLS(
		context.Background(),
		engagementID,
		"https://example.com/",
		"GET",
		testPublicDNS(),
		localOnlyTestDialer(server),
		clientTLS,
	)
	if err != nil {
		t.Fatalf("guarded fetch: %v", err)
	}
	if result.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", result.StatusCode, http.StatusNoContent)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := second.SetExecutionEnabled(ctx, "gate-post-success", true); err != nil {
		t.Fatalf("final gate leaked its write transaction after success: %v", err)
	}

	var version int
	if err := first.db.QueryRowContext(context.Background(),
		"PRAGMA user_version",
	).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != schemaVersion {
		t.Fatalf("schema version = %d, want %d", version, schemaVersion)
	}
	if _, err := first.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain failed after successful fetch: %v", err)
	}
}

func TestFinalGateReleasedBeforeFailedTLSHandshake(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)

	client, server := net.Pipe()
	_ = server.Close()

	_, err := first.fetchHTTPSWithDialer(
		context.Background(),
		engagementID,
		"https://example.com/",
		"GET",
		testPublicDNS(),
		func(context.Context, string, string) (net.Conn, error) {
			return client, nil
		},
	)
	if err == nil {
		t.Fatal("expected the TLS handshake to fail")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := second.SetExecutionEnabled(ctx, "gate-tls-failure", true); err != nil {
		t.Fatalf("final gate lock leaked after a failed TLS handshake: %v", err)
	}
	if _, err := first.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain failed after failed TLS handshake: %v", err)
	}
}

func TestKillSwitchFromSecondStoreBlocksBeforeDNS(t *testing.T) {
	first, engagementID := newGateTestEnvironment(t)
	second := openSecondTestStore(t, first)

	if err := second.ActivateKillSwitch(
		context.Background(),
		"second-store-kill",
		"block requests before DNS",
	); err != nil {
		t.Fatal(err)
	}

	resolver := &countingIPResolver{}
	dialCalled := false
	_, err := first.fetchHTTPSWithDialer(
		context.Background(),
		engagementID,
		"https://example.com/",
		"GET",
		resolver,
		func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("dial must not run while the kill switch is active")
		},
	)
	if !errors.Is(err, ErrKillSwitchActive) {
		t.Fatalf("error = %v, want ErrKillSwitchActive", err)
	}
	if resolver.calls != 0 {
		t.Fatalf("DNS calls = %d, want 0", resolver.calls)
	}
	if dialCalled {
		t.Fatal("dial ran while the kill switch was active")
	}

	control, err := first.GetExecutionControl(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !control.KillSwitchActive {
		t.Fatal("committed kill switch is not visible")
	}
	if _, err := first.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain failed after kill switch block: %v", err)
	}
}
