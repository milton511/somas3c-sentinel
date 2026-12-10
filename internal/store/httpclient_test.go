package store

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func enableHTTPTestExecution(t *testing.T, s *Store) {
	t.Helper()
	if err := s.SetExecutionEnabled(
		context.Background(),
		"http-test-operator",
		true,
	); err != nil {
		t.Fatalf("enable execution for HTTP test: %v", err)
	}
}

type countingIPResolver struct {
	calls int
}

func (r *countingIPResolver) LookupIPAddr(
	_ context.Context,
	_ string,
) ([]net.IPAddr, error) {
	r.calls++
	return []net.IPAddr{fakeIP("1.1.1.1")}, nil
}

type disablingResolver struct {
	store *Store
	calls int
}

func (r *disablingResolver) LookupIPAddr(
	ctx context.Context,
	_ string,
) ([]net.IPAddr, error) {
	r.calls++
	if err := r.store.SetExecutionEnabled(
		ctx,
		"during-dns-test",
		false,
	); err != nil {
		return nil, err
	}
	return []net.IPAddr{fakeIP("1.1.1.1")}, nil
}

type mutatingIPResolver struct {
	mutate func(context.Context) error
}

func (r mutatingIPResolver) LookupIPAddr(
	ctx context.Context,
	_ string,
) ([]net.IPAddr, error) {
	if err := r.mutate(ctx); err != nil {
		return nil, err
	}
	return []net.IPAddr{fakeIP("1.1.1.1")}, nil
}

type revokingResolver struct {
	store  *Store
	authID string
}

func (r revokingResolver) LookupIPAddr(
	ctx context.Context,
	_ string,
) ([]net.IPAddr, error) {
	if err := r.store.RevokeAuthorization(
		ctx, "test-revoker", r.authID,
		"revoked during DNS resolution test",
	); err != nil {
		return nil, err
	}
	return []net.IPAddr{fakeIP("1.1.1.1")}, nil
}

func TestGuardedFetchRejectsMethodsOtherThanGETAndHEAD(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	dialCalled := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("test dial must not be reached")
	}

	_, err := s.fetchHTTPSWithDialer(
		context.Background(), engagementID,
		"https://example.com/", "POST",
		fakeResolver{"example.com": {fakeIP("1.1.1.1")}},
		dial,
	)
	if err == nil {
		t.Fatal("POST unexpectedly accepted")
	}
	if dialCalled {
		t.Fatal("network dial unexpectedly reached")
	}
}

func TestGuardedFetchUsesPinnedIP(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)

	var dialAddress string
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" {
			t.Errorf("network = %q, want tcp", network)
		}
		dialAddress = address
		return nil, errors.New("intentional test stop before connection")
	}

	_, err := s.fetchHTTPSWithDialer(
		context.Background(), engagementID,
		"https://example.com/", "GET",
		fakeResolver{"example.com": {fakeIP("1.1.1.1")}},
		dial,
	)
	if err == nil {
		t.Fatal("expected injected dial to stop request")
	}
	if dialAddress != "1.1.1.1:443" {
		t.Fatalf("dial destination = %q, want 1.1.1.1:443", dialAddress)
	}
	if strings.Contains(dialAddress, "example.com") {
		t.Fatal("dial attempted hostname instead of pinned IP")
	}
}

func TestGuardedFetchRechecksRevocationBeforeDial(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)

	var authID string
	if err := s.db.QueryRowContext(ctx,
		"SELECT id FROM authorizations WHERE engagement_id = ?",
		engagementID,
	).Scan(&authID); err != nil {
		t.Fatal(err)
	}

	dialCalled := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("network must not be reached after revocation")
	}

	_, err := s.fetchHTTPSWithDialer(
		ctx, engagementID, "https://example.com/", "GET",
		revokingResolver{store: s, authID: authID},
		dial,
	)
	if err == nil {
		t.Fatal("request unexpectedly passed after authorization revocation")
	}
	if dialCalled {
		t.Fatal("network dial occurred after authorization revocation")
	}
	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain failed after blocked request: %v", err)
	}
}

func TestHardBlockedIPIncludesSpecialPurposeRanges(t *testing.T) {
	cases := []string{
		"192.0.2.1",
		"198.18.0.1",
		"255.255.255.255",
		"64:ff9b::808:808",
		"64:ff9b:1::1",
		"100:0:0:1::1",
		"2001:1::1",
		"2001:db8::1",
		"2002::1",
		"3fff::1",
		"5f00::1",
	}
	for _, raw := range cases {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if !hardBlockedIP(ip) {
			t.Errorf("special-purpose address %s was not blocked", raw)
		}
	}
}

func TestHTTPAuditRedactsURLPathAndQuery(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)

	dial := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("synthetic test connection failure")
	}

	_, err := s.fetchHTTPSWithDialer(
		ctx,
		engagementID,
		"https://example.com/private-path?token=sentinel-secret-redaction",
		"GET",
		fakeResolver{"example.com": {fakeIP("1.1.1.1")}},
		dial,
	)
	if err == nil {
		t.Fatal("expected synthetic connection failure")
	}

	var details string
	if err := s.db.QueryRowContext(ctx,
		"SELECT group_concat(details_json, ' ') FROM audit_events",
	).Scan(&details); err != nil {
		t.Fatal(err)
	}

	for _, secret := range []string{
		"sentinel-secret-redaction",
		"private-path",
	} {
		if strings.Contains(details, secret) {
			t.Errorf("audit log leaked sensitive URL content: %q", secret)
		}
	}

	if !strings.Contains(details, "error_type") {
		t.Error("audit log does not contain the redacted error type")
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain verification failed: %v", err)
	}
}

func TestGuardedFetchRejectsWhenExecutionIsDisabledBeforeDNS(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	resolver := &countingIPResolver{}
	dialCalled := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("dial must not be reached")
	}

	_, err := s.fetchHTTPSWithDialer(
		context.Background(),
		engagementID,
		"https://example.com/",
		"GET",
		resolver,
		dial,
	)
	if !errors.Is(err, ErrExecutionDisabled) {
		t.Fatalf("error = %v, want ErrExecutionDisabled", err)
	}
	if resolver.calls != 0 {
		t.Fatalf("DNS calls = %d, want 0", resolver.calls)
	}
	if dialCalled {
		t.Fatal("dialer was called while execution was disabled")
	}
}

func TestGuardedFetchRejectsWhenKillSwitchIsActiveBeforeDNS(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	if err := s.ActivateKillSwitch(
		context.Background(),
		"kill-switch-test",
		"block HTTP regression test",
	); err != nil {
		t.Fatal(err)
	}

	resolver := &countingIPResolver{}
	dialCalled := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("dial must not be reached")
	}

	_, err := s.fetchHTTPSWithDialer(
		context.Background(),
		engagementID,
		"https://example.com/",
		"GET",
		resolver,
		dial,
	)
	if !errors.Is(err, ErrKillSwitchActive) {
		t.Fatalf("error = %v, want ErrKillSwitchActive", err)
	}
	if resolver.calls != 0 {
		t.Fatalf("DNS calls = %d, want 0", resolver.calls)
	}
	if dialCalled {
		t.Fatal("dialer was called while kill switch was active")
	}
}

func TestGuardedFetchRechecksExecutionControlAfterDNS(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)
	ctx := context.Background()

	if err := s.SetExecutionEnabled(ctx, "test-admin", true); err != nil {
		t.Fatal(err)
	}

	resolver := &disablingResolver{store: s}
	dialCalled := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialCalled = true
		return nil, errors.New("dial must not be reached after execution is disabled")
	}

	_, err := s.fetchHTTPSWithDialer(
		ctx,
		engagementID,
		"https://example.com/",
		"GET",
		resolver,
		dial,
	)
	if !errors.Is(err, ErrExecutionDisabled) {
		t.Fatalf("error = %v, want ErrExecutionDisabled", err)
	}
	if resolver.calls != 1 {
		t.Fatalf("DNS calls = %d, want 1", resolver.calls)
	}
	if dialCalled {
		t.Fatal("dialer was called after execution was disabled during DNS")
	}

	control, err := s.GetExecutionControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if control.ExecutionEnabled {
		t.Fatal("execution unexpectedly remained enabled")
	}
}

func TestFetchHTTPSForWorkerRejectsZeroBudgetBeforeDNS(t *testing.T) {
	s, claim := createClaimedExecutionWorker(t)
	resolver := &countingIPResolver{}

	_, err := s.fetchHTTPSForWorkerWithDialer(
		context.Background(),
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		claim.EngagementID,
		"https://example.com/",
		"GET",
		resolver,
		nil,
		nil,
	)

	if !errors.Is(err, ErrWorkerRequestBudgetExhausted) {
		t.Fatalf("fetch error = %v, want budget exhausted", err)
	}
	if resolver.calls != 0 {
		t.Fatalf("DNS resolver called %d times; want zero", resolver.calls)
	}
}

// Reservations must reach one terminal state, and finalization must never
// refund the request budget.
func TestWorkerRequestReservationFinalizesExactlyOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failed bool
		want   string
	}{
		{name: "completed", want: "completed"},
		{name: "failed", failed: true, want: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, claim := createClaimedExecutionWorker(t)
			ctx := context.Background()

			if _, err := s.db.ExecContext(ctx, `
				UPDATE worker_runs SET request_budget = 1 WHERE id = ?
			`, claim.RunID); err != nil {
				t.Fatal(err)
			}

			reservationID, tokenHash, err := s.reserveWorkerRequest(
				ctx, claim.WorkerID, claim.RunID,
				claim.LeaseToken, claim.EngagementID,
			)
			if err != nil {
				t.Fatalf("reserve request: %v", err)
			}

			auth := &workerRequestAuthorization{
				WorkerID:      claim.WorkerID,
				RunID:         claim.RunID,
				EngagementID:  claim.EngagementID,
				TokenHash:     tokenHash,
				ReservationID: reservationID,
			}

			if err := s.finishRequestReservation(ctx, auth, tc.failed); err != nil {
				t.Fatalf("finish reservation: %v", err)
			}

			var status, finishedAt string
			var used int
			if err := s.db.QueryRowContext(ctx, `
				SELECT rr.status, rr.finished_at, wr.requests_used
				FROM request_reservations rr
				JOIN worker_runs wr ON wr.id = rr.worker_run_id
				WHERE rr.reservation_id = ?
			`, reservationID).Scan(&status, &finishedAt, &used); err != nil {
				t.Fatal(err)
			}

			if status != tc.want {
				t.Fatalf("reservation status = %q, want %q", status, tc.want)
			}
			if finishedAt == "" {
				t.Fatal("finished_at was not set")
			}
			if used != 1 {
				t.Fatalf("requests_used = %d, want 1; budget must not be refunded", used)
			}

			if err := s.finishRequestReservation(ctx, auth, tc.failed); err == nil {
				t.Fatal("second finalization unexpectedly succeeded")
			}

			if _, err := s.VerifyAuditChain(ctx); err != nil {
				t.Fatalf("audit chain verification failed: %v", err)
			}
		})
	}
}

// Revocation during DNS resolution must prevent the worker request from
// reaching the dialer and must finalize its reservation as failed.
// Lease expiry and cancellation during DNS resolution must be detected by
// the final reservation check before the injected connection dialer is reached.
func TestWorkerFetchRejectsLeaseExpiryAndCancellationDuringDNS(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(context.Context, *Store, WorkerClaim) error
	}{
		{
			name: "lease expires during DNS",
			mutate: func(ctx context.Context, s *Store, claim WorkerClaim) error {
				_, err := s.db.ExecContext(ctx, `
					UPDATE worker_runs
					SET lease_expires_at = ?
					WHERE id = ?
				`, timestamp(time.Now().UTC().Add(-time.Second)), claim.RunID)
				return err
			},
		},
		{
			name: "cancellation requested during DNS",
			mutate: func(ctx context.Context, s *Store, claim WorkerClaim) error {
				return s.RequestTaskCancellation(
					ctx,
					"test-operator",
					claim.TaskID,
					"synthetic cancellation during DNS test",
				)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, claim := createClaimedExecutionWorker(t)
			ctx := context.Background()

			if _, err := s.db.ExecContext(ctx, `
				UPDATE worker_runs SET request_budget = 1 WHERE id = ?
			`, claim.RunID); err != nil {
				t.Fatal(err)
			}

			dialCalls := 0
			testDial := func(context.Context, string, string) (net.Conn, error) {
				dialCalls++
				return nil, errors.New("injected dialer must not be reached")
			}

			resolver := mutatingIPResolver{
				mutate: func(ctx context.Context) error {
					return tc.mutate(ctx, s, claim)
				},
			}

			_, fetchErr := s.fetchHTTPSForWorkerWithDialer(
				ctx,
				claim.WorkerID,
				claim.RunID,
				claim.LeaseToken,
				claim.EngagementID,
				"https://example.com/",
				"GET",
				resolver,
				testDial,
				nil,
			)
			if fetchErr == nil {
				t.Fatal("worker fetch unexpectedly succeeded after worker state changed during DNS")
			}
			if dialCalls != 0 {
				t.Fatalf("dialer called %d times; want 0", dialCalls)
			}

			var reservations, failed, used int
			err := s.db.QueryRowContext(ctx, `
				SELECT
					COUNT(*),
					SUM(CASE WHEN rr.status = 'failed' THEN 1 ELSE 0 END),
					MAX(wr.requests_used)
				FROM request_reservations rr
				JOIN worker_runs wr ON wr.id = rr.worker_run_id
				WHERE rr.worker_run_id = ?
			`, claim.RunID).Scan(&reservations, &failed, &used)
			if err != nil {
				t.Fatal(err)
			}

			if reservations != 1 {
				t.Fatalf("reservation count = %d, want 1", reservations)
			}
			if failed != 1 {
				t.Fatalf("failed reservation count = %d, want 1", failed)
			}
			if used != 1 {
				t.Fatalf("requests_used = %d, want 1; failed request must not refund budget", used)
			}

			if _, err := s.VerifyAuditChain(ctx); err != nil {
				t.Fatalf("audit chain verification failed: %v", err)
			}
		})
	}
}

func TestWorkerFetchRevocationFailsReservationWithoutRefund(t *testing.T) {
	s, claim := createClaimedExecutionWorker(t)
	ctx := context.Background()

	if _, err := s.db.ExecContext(ctx, `
		UPDATE worker_runs SET request_budget = 1 WHERE id = ?
	`, claim.RunID); err != nil {
		t.Fatal(err)
	}

	var authID string
	if err := s.db.QueryRowContext(ctx, `
		SELECT id FROM authorizations WHERE engagement_id = ?
	`, claim.EngagementID).Scan(&authID); err != nil {
		t.Fatal(err)
	}

	_, fetchErr := s.fetchHTTPSForWorkerWithDialer(
		ctx,
		claim.WorkerID,
		claim.RunID,
		claim.LeaseToken,
		claim.EngagementID,
		"https://example.com/",
		"GET",
		revokingResolver{store: s, authID: authID},
		nil,
		nil,
	)
	if fetchErr == nil {
		t.Fatal("worker fetch unexpectedly succeeded after authorization revocation")
	}

	var reservations, failed, used int
	if err := s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			SUM(CASE WHEN rr.status = 'failed' THEN 1 ELSE 0 END),
			MAX(wr.requests_used)
		FROM request_reservations rr
		JOIN worker_runs wr ON wr.id = rr.worker_run_id
		WHERE rr.worker_run_id = ?
	`, claim.RunID).Scan(&reservations, &failed, &used); err != nil {
		t.Fatal(err)
	}

	if reservations != 1 {
		t.Fatalf("reservation count = %d, want 1", reservations)
	}
	if failed != 1 {
		t.Fatalf("failed reservation count = %d, want 1", failed)
	}
	if used != 1 {
		t.Fatalf("requests_used = %d, want 1; failed request must not refund budget", used)
	}

	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain verification failed: %v", err)
	}
}

// TestWorkerFetchRechecksEngagementAndExecutionPolicyDuringDNS verifies that
// policy changes after request reservation but during DNS resolution prevent
// the connection dialer from being reached.
func TestWorkerFetchRechecksEngagementAndExecutionPolicyDuringDNS(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(context.Context, *Store, WorkerClaim) error
	}{
		{
			name: "execution disabled during DNS",
			mutate: func(ctx context.Context, s *Store, claim WorkerClaim) error {
				return s.SetExecutionEnabled(ctx, "test-operator", false)
			},
		},
		{
			name: "kill switch activated during DNS",
			mutate: func(ctx context.Context, s *Store, claim WorkerClaim) error {
				return s.ActivateKillSwitch(
					ctx,
					"test-operator",
					"synthetic kill-switch regression test",
				)
			},
		},
		{
			name: "engagement paused during DNS",
			mutate: func(ctx context.Context, s *Store, claim WorkerClaim) error {
				return s.PauseEngagement(
					ctx,
					"test-operator",
					claim.EngagementID,
				)
			},
		},
		{
			name: "approved scope revoked during DNS",
			mutate: func(ctx context.Context, s *Store, claim WorkerClaim) error {
				var scopeID string
				if err := s.db.QueryRowContext(ctx, `
					SELECT id
					FROM scope_assets
					WHERE engagement_id = ?
					  AND status = 'approved'
				`, claim.EngagementID).Scan(&scopeID); err != nil {
					return err
				}

				return s.RevokeScopeAsset(
					ctx,
					"test-operator",
					scopeID,
					"synthetic scope-revocation regression test",
				)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, claim := createClaimedExecutionWorker(t)
			ctx := context.Background()

			// Test-only budget. Production task claims remain at zero.
			if _, err := s.db.ExecContext(ctx, `
				UPDATE worker_runs
				SET request_budget = 1
				WHERE id = ?
			`, claim.RunID); err != nil {
				t.Fatal(err)
			}

			dialCalls := 0
			testDial := func(context.Context, string, string) (net.Conn, error) {
				dialCalls++
				return nil, errors.New("injected dialer must not be reached")
			}

			resolver := mutatingIPResolver{
				mutate: func(ctx context.Context) error {
					return tc.mutate(ctx, s, claim)
				},
			}

			_, fetchErr := s.fetchHTTPSForWorkerWithDialer(
				ctx,
				claim.WorkerID,
				claim.RunID,
				claim.LeaseToken,
				claim.EngagementID,
				"https://example.com/",
				"GET",
				resolver,
				testDial,
				nil,
			)

			if fetchErr == nil {
				t.Fatal("worker fetch unexpectedly succeeded after policy changed during DNS")
			}
			if dialCalls != 0 {
				t.Fatalf("dialer called %d times; want 0", dialCalls)
			}

			var reservations, failed, used int
			err := s.db.QueryRowContext(ctx, `
				SELECT
					COUNT(*),
					SUM(CASE WHEN rr.status = 'failed' THEN 1 ELSE 0 END),
					MAX(wr.requests_used)
				FROM request_reservations rr
				JOIN worker_runs wr ON wr.id = rr.worker_run_id
				WHERE rr.worker_run_id = ?
			`, claim.RunID).Scan(&reservations, &failed, &used)
			if err != nil {
				t.Fatal(err)
			}

			if reservations != 1 {
				t.Fatalf("reservation count = %d, want 1", reservations)
			}
			if failed != 1 {
				t.Fatalf("failed reservation count = %d, want 1", failed)
			}
			if used != 1 {
				t.Fatalf(
					"requests_used = %d, want 1; failed request must not refund budget",
					used,
				)
			}

			if _, err := s.VerifyAuditChain(ctx); err != nil {
				t.Fatalf("audit chain verification failed: %v", err)
			}
		})
	}
}
