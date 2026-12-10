package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxHTTPResponseBytes  = 1 << 20
	guardedRequestTimeout = 15 * time.Second
)

type FetchResult struct {
	StatusCode  int           `json:"status_code"`
	ContentType string        `json:"content_type"`
	Body        []byte        `json:"body"`
	BodyBytes   int           `json:"body_bytes"`
	RemoteIP    string        `json:"remote_ip"`
	Duration    time.Duration `json:"duration"`
	Redirect    bool          `json:"redirect"`
}

// FetchHTTPS is disabled because it has no authenticated worker identity
// and cannot reserve a worker request budget.
func (s *Store) FetchHTTPS(
	ctx context.Context,
	engagementID, rawURL, method string,
	resolver IPResolver,
) (FetchResult, error) {
	return FetchResult{}, errors.New(
		"unbudgeted HTTP fetch is disabled; use FetchHTTPSForWorker",
	)
}

// FetchHTTPSForWorker requires an authenticated worker lease and consumes
// one request-budget unit before DNS resolution or network activity. DNS
// resolution and transport configuration are owned by this execution adapter;
// callers do not supply a resolver.
func (s *Store) FetchHTTPSForWorker(
	ctx context.Context,
	workerID, runID, leaseToken string,
	engagementID, rawURL, method string,
) (FetchResult, error) {
	return s.fetchHTTPSForWorkerWithDialer(
		ctx, workerID, runID, leaseToken,
		engagementID, rawURL, method, nil, nil, nil,
	)
}

// fetchHTTPSForWorkerWithDialer keeps production dialing unchanged while
// allowing tests to verify that rejected worker requests never reach a dialer
// and to configure a trusted test TLS certificate for local test servers.
func (s *Store) fetchHTTPSForWorkerWithDialer(
	ctx context.Context,
	workerID, runID, leaseToken string,
	engagementID, rawURL, method string,
	resolver IPResolver,
	testDial func(context.Context, string, string) (net.Conn, error),
	testTLSConfig *tls.Config,
) (FetchResult, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method != http.MethodGet && method != http.MethodHead {
		return FetchResult{}, errors.New("only GET and HEAD requests are permitted")
	}

	reservationID, tokenHash, err := s.reserveWorkerRequest(
		ctx, workerID, runID, leaseToken, engagementID,
	)
	if err != nil {
		return FetchResult{}, fmt.Errorf("worker request reservation refused: %w", err)
	}

	auth := &workerRequestAuthorization{
		WorkerID:      strings.TrimSpace(workerID),
		RunID:         runID,
		EngagementID:  strings.TrimSpace(engagementID),
		TokenHash:     tokenHash,
		ReservationID: reservationID,
	}

	result, fetchErr := s.fetchHTTPSInternal(
		ctx, engagementID, rawURL, method, resolver, testDial, testTLSConfig, auth,
	)

	finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finishCancel()

	finishErr := s.finishRequestReservation(finishCtx, auth, fetchErr != nil)
	if finishErr != nil {
		if fetchErr != nil {
			return FetchResult{}, errors.Join(
				fetchErr,
				fmt.Errorf("request reservation finalization failed: %w", finishErr),
			)
		}
		return FetchResult{}, fmt.Errorf(
			"HTTP response received but reservation finalization failed: %w",
			finishErr,
		)
	}

	return result, fetchErr
}

// testDial is an injectable connection function for tests. Production
// callers leave it nil and use net.Dialer.
func (s *Store) fetchHTTPSWithDialer(
	ctx context.Context,
	engagementID, rawURL, method string,
	resolver IPResolver,
	testDial func(context.Context, string, string) (net.Conn, error),
) (FetchResult, error) {
	return s.fetchHTTPSInternal(ctx, engagementID, rawURL, method, resolver, testDial, nil, nil)
}

// Test-only helper: permits a private test CA while preserving normal
// certificate and hostname verification. Production code never calls this.
func (s *Store) fetchHTTPSWithTestTLS(
	ctx context.Context,
	engagementID, rawURL, method string,
	resolver IPResolver,
	testDial func(context.Context, string, string) (net.Conn, error),
	testTLSConfig *tls.Config,
) (FetchResult, error) {
	return s.fetchHTTPSInternal(ctx, engagementID, rawURL, method, resolver, testDial, testTLSConfig, nil)
}

func (s *Store) fetchHTTPSInternal(
	ctx context.Context,
	engagementID, rawURL, method string,
	resolver IPResolver,
	testDial func(context.Context, string, string) (net.Conn, error),
	testTLSConfig *tls.Config,
	workerAuth *workerRequestAuthorization,
) (FetchResult, error) {
	var empty FetchResult

	if testDial == nil && workerAuth == nil {
		return empty, errors.New("production HTTP dialing requires an authenticated worker reservation")
	}

	method = strings.ToUpper(strings.TrimSpace(method))
	if method != http.MethodGet && method != http.MethodHead {
		return empty, errors.New("only GET and HEAD requests are permitted")
	}

	// Network execution requires explicit global enablement. Check before
	// DNS resolution, then recheck inside validatePinnedAddress immediately
	// before every connection attempt.
	if err := s.requireExecutionEnabled(ctx); err != nil {
		return empty, fmt.Errorf("guarded HTTP execution blocked: %w", err)
	}

	plan, err := s.AuthorizeURL(ctx, engagementID, rawURL, resolver)
	if err != nil {
		return empty, fmt.Errorf("target preflight blocked: %w", err)
	}

	if err := s.recordHTTPEvent(engagementID, "http.request.start", "started",
		map[string]any{
			"method": method,

			"hostname":         plan.Hostname,
			"port":             plan.Port,
			"pinned_addresses": plan.Addresses,
			"valid_until":      plan.ValidUntil,
		}); err != nil {
		return empty, fmt.Errorf("request refused because start audit failed: %w", err)
	}

	requestCtx, cancel := context.WithTimeout(ctx, guardedRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(requestCtx, method, plan.URL, nil)
	if err != nil {
		_ = s.recordHTTPEvent(engagementID, "http.request.finish", "failed",
			map[string]any{"error_type": fmt.Sprintf("%T", err)})
		return empty, fmt.Errorf("create HTTP request: %w", err)
	}
	req.Header.Set("User-Agent", "Somas3c-Sentinel/0.1")
	req.Header.Set("Accept", "*/*")

	var selectedIP string
	var selectedMu sync.Mutex

	var dial func(context.Context, string, string) (net.Conn, error)
	if testDial != nil {
		dial = testDial
	} else {
		d := &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 15 * time.Second,
		}
		dial = d.DialContext
	}

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if testTLSConfig != nil {
		if testTLSConfig.InsecureSkipVerify || testTLSConfig.ServerName != "" {
			return empty, errors.New("test TLS configuration cannot disable or override certificate hostname verification")
		}
		tlsConfig = testTLSConfig.Clone()
		if tlsConfig.MinVersion < tls.VersionTLS12 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}

	transport := &http.Transport{
		Proxy:                  nil,
		ForceAttemptHTTP2:      false,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxConnsPerHost:        1,
		MaxResponseHeaderBytes: 64 * 1024,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  7 * time.Second,
		TLSClientConfig:        tlsConfig,
	}

	transport.DialContext = func(
		dialCtx context.Context,
		network, address string,
	) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("blocked network type %q", network)
		}

		requestedHost, portText, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid transport destination: %w", err)
		}

		requestedPort, err := strconv.Atoi(portText)
		if err != nil || requestedPort != int(plan.Port) {
			return nil, errors.New("transport port differs from approved port")
		}

		canonicalHost, err := canonicalDialHost(requestedHost)
		if err != nil {
			return nil, err
		}
		if canonicalHost != plan.Hostname {
			return nil, errors.New("transport hostname differs from approved hostname")
		}

		var lastErr error
		for _, rawIP := range plan.Addresses {
			ip, err := netip.ParseAddr(rawIP)
			if err != nil || !ip.IsValid() || ip.Zone() != "" {
				return nil, errors.New("invalid pinned address in connection plan")
			}
			ip = ip.Unmap()

			if network == "tcp4" && !ip.Is4() {
				continue
			}
			if network == "tcp6" && !ip.Is6() {
				continue
			}

			// The final policy gate holds SQLite's writer lock from the
			// last authorization read through the completed TCP connect.
			// Policy mutations cannot commit in that window.
			destination := net.JoinHostPort(ip.String(), portText)
			conn, err := s.dialWithPolicyGate(
				dialCtx, plan, canonicalHost, requestedPort, ip, workerAuth,
				network, destination, dial,
			)
			if err != nil {
				var blocked *policyGateBlockedError
				if errors.As(err, &blocked) {
					return nil, fmt.Errorf("request-time policy recheck failed: %w", err)
				}
				lastErr = err
				continue
			}

			selectedMu.Lock()
			selectedIP = ip.String()
			selectedMu.Unlock()
			return conn, nil
		}

		if lastErr != nil {
			return nil, fmt.Errorf("approved pinned addresses failed: %w", lastErr)
		}
		return nil, errors.New("no pinned address matched the network family")
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   guardedRequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()

	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		duration := time.Since(started)

		selectedMu.Lock()
		remote := selectedIP
		selectedMu.Unlock()

		auditErr := s.recordHTTPEvent(
			engagementID, "http.request.finish", "failed",
			map[string]any{
				"error_type":  fmt.Sprintf("%T", err),
				"remote_ip":   remote,
				"duration_ms": duration.Milliseconds(),
			},
		)
		if auditErr != nil {
			return empty, fmt.Errorf("request failed: %v; failure audit failed: %w", err, auditErr)
		}
		return empty, fmt.Errorf("guarded HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		auditErr := s.recordHTTPEvent(engagementID, "http.request.finish", "failed",
			map[string]any{
				"error_type":  fmt.Sprintf("%T", err),
				"status_code": resp.StatusCode,
			})
		if auditErr != nil {
			return empty, fmt.Errorf("read response failed: %v; audit failed: %w", err, auditErr)
		}
		return empty, fmt.Errorf("read HTTP response: %w", err)
	}

	if len(body) > maxHTTPResponseBytes {
		reason := errors.New("HTTP response exceeded the 1 MiB limit")
		auditErr := s.recordHTTPEvent(engagementID, "http.request.finish", "failed",
			map[string]any{
				"reason":      reason.Error(),
				"status_code": resp.StatusCode,
			})
		if auditErr != nil {
			return empty, fmt.Errorf("%v; failure audit failed: %w", reason, auditErr)
		}
		return empty, reason
	}

	selectedMu.Lock()
	remote := selectedIP
	selectedMu.Unlock()

	result := FetchResult{
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
		BodyBytes:   len(body),
		RemoteIP:    remote,
		Duration:    time.Since(started),
		Redirect:    resp.StatusCode >= 300 && resp.StatusCode < 400,
	}

	if err := s.recordHTTPEvent(engagementID, "http.request.finish", "completed",
		map[string]any{
			"status_code":  result.StatusCode,
			"content_type": result.ContentType,
			"body_bytes":   result.BodyBytes,
			"remote_ip":    result.RemoteIP,
			"duration_ms":  result.Duration.Milliseconds(),
			"redirect":     result.Redirect,
		}); err != nil {
		return empty, fmt.Errorf("response received but completion audit failed: %w", err)
	}

	return result, nil
}

func (s *Store) requireExecutionEnabled(ctx context.Context) error {
	var enabled, killSwitch int

	err := s.db.QueryRowContext(ctx, `
		SELECT execution_enabled, kill_switch_active
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(&enabled, &killSwitch)
	if err != nil {
		return fmt.Errorf("read global execution control: %w", err)
	}

	if killSwitch == 1 {
		return ErrKillSwitchActive
	}
	if enabled != 1 {
		return ErrExecutionDisabled
	}
	return nil
}

func canonicalDialHost(host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("IPv6 zone identifiers are not accepted")
		}
		return ip.Unmap().String(), nil
	}
	return normalizeScope("domain", host)
}

func validatePinnedAddressTx(
	ctx context.Context,
	tx *sql.Tx,
	plan DialPlan,
	requestedHost string,
	requestedPort int,
	candidate netip.Addr,
	workerAuth *workerRequestAuthorization,
	now time.Time,
	allowLoopback bool,
) error {
	validUntil, err := time.Parse(time.RFC3339Nano, plan.ValidUntil)
	if err != nil || !now.Before(validUntil) {
		return errors.New("connection plan has expired")
	}

	_, planHost, planPort, literalIP, err := parseHTTPSURL(plan.URL)
	if err != nil {
		return fmt.Errorf("invalid connection plan URL: %w", err)
	}
	if planHost != plan.Hostname || planPort != int(plan.Port) {
		return errors.New("plan URL does not match plan hostname and port")
	}
	if requestedHost != plan.Hostname || requestedPort != int(plan.Port) {
		return errors.New("connection destination differs from approved plan")
	}

	expectedTLSName := planHost
	if literalIP.IsValid() {
		expectedTLSName = ""
	}
	if plan.TLSName != expectedTLSName {
		return errors.New("plan TLS name does not match URL")
	}

	candidate = candidate.Unmap()
	found := false
	for _, raw := range plan.Addresses {
		ip, err := netip.ParseAddr(raw)
		if err == nil && ip.Unmap() == candidate {
			found = true
			break
		}
	}
	if !found {
		return errors.New("candidate is not in the pinned address list")
	}
	if hardBlockedIP(candidate) {
		// Loopback is hard-blocked in production so synthetic tests cannot
		// reach local services through the production gate. Integration tests
		// may opt in with allowLoopback; this flag is never set in production.
		if !(candidate.IsLoopback() && allowLoopback) {
			return fmt.Errorf("candidate %s is in a blocked address range", candidate)
		}
	}

	// Recheck global execution control in the same transaction as the
	// engagement, authorization, worker reservation and scope validation.
	var executionEnabled, killSwitch int
	if err := tx.QueryRowContext(ctx, `
		SELECT execution_enabled, kill_switch_active
		FROM execution_control
		WHERE singleton_id = 1
	`).Scan(&executionEnabled, &killSwitch); err != nil {
		return fmt.Errorf("recheck global execution control: %w", err)
	}
	if killSwitch == 1 {
		return ErrKillSwitchActive
	}
	if executionEnabled != 1 {
		return ErrExecutionDisabled
	}

	if workerAuth != nil {
		if err := validateWorkerRequestReservationTx(
			ctx, tx, workerAuth, now,
		); err != nil {
			return fmt.Errorf("worker reservation revalidation failed: %w", err)
		}
	}

	var status string
	if err := tx.QueryRowContext(ctx,
		"SELECT status FROM engagements WHERE id = ?",
		plan.EngagementID,
	).Scan(&status); err != nil {
		return fmt.Errorf("engagement lookup failed: %w", err)
	}
	if status != "active" {
		return fmt.Errorf("engagement is no longer active: %s", status)
	}

	active, err := authorizationActiveTx(ctx, tx, plan.EngagementID, now)
	if err != nil {
		return err
	}
	if !active {
		return errors.New("authorization is no longer active")
	}

	scopes, err := loadApprovedScopes(ctx, tx, plan.EngagementID)
	if err != nil {
		return err
	}

	if literalIP.IsValid() {
		if !ipScopeApproved(scopes, literalIP, requestedPort) {
			return errors.New("literal IP is no longer approved on this port")
		}
	} else if !domainScopeApproved(scopes, planHost, requestedPort) {
		return errors.New("hostname is no longer approved on this port")
	}

	if candidate.IsPrivate() && !ipScopeApproved(scopes, candidate, requestedPort) {
		return fmt.Errorf("private candidate %s lacks explicit IP/CIDR approval", candidate)
	}

	return nil
}

// policyGateBlockedError marks failures of the final policy gate itself: the
// write transaction could not be acquired, validation failed, or the commit
// failed after the connection was established. Callers must fail closed and
// must not retry another pinned address after such an error.
type policyGateBlockedError struct {
	err error
}

func (e *policyGateBlockedError) Error() string { return e.err.Error() }

func (e *policyGateBlockedError) Unwrap() error { return e.err }

func (s *Store) dialWithPolicyGate(
	ctx context.Context,
	plan DialPlan,
	requestedHost string,
	requestedPort int,
	candidate netip.Addr,
	workerAuth *workerRequestAuthorization,
	network, destination string,
	dial func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	if s == nil || s.gateDB == nil {
		return nil, &policyGateBlockedError{errors.New("execution gate database is not open")}
	}

	// BEGIN IMMEDIATE acquires SQLite's writer lock up front. Every policy
	// mutation is routed through the same lock, so none can commit between
	// the validation below and the completed TCP connect.
	tx, err := s.gateDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, &policyGateBlockedError{fmt.Errorf("acquire final execution gate: %w", err)}
	}

	now := time.Now().UTC()
	if err := validatePinnedAddressTx(
		ctx, tx, plan, requestedHost, requestedPort, candidate, workerAuth, now,
		s.testOnlyAllowLoopback,
	); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			return nil, &policyGateBlockedError{errors.Join(
				err,
				fmt.Errorf("release final execution gate: %w", rbErr),
			)}
		}
		return nil, &policyGateBlockedError{err}
	}

	// Hold the gate only through the TCP connect. TLS, headers and the body
	// are outside this synchronization window.
	conn, dialErr := dial(ctx, network, destination)
	if dialErr != nil {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			return nil, &policyGateBlockedError{errors.Join(
				dialErr,
				fmt.Errorf("release final execution gate: %w", rbErr),
			)}
		}
		return nil, fmt.Errorf("connection attempt failed: %w", dialErr)
	}

	if err := tx.Commit(); err != nil {
		// The socket was established but the gate could not be committed, so
		// the authorization is not durable. Never hand this connection to the
		// transport.
		closeErr := conn.Close()
		if closeErr != nil {
			return nil, &policyGateBlockedError{errors.Join(
				fmt.Errorf("commit final execution gate: %w", err),
				fmt.Errorf("close uncommitted connection: %w", closeErr),
			)}
		}
		return nil, &policyGateBlockedError{fmt.Errorf("commit final execution gate: %w", err)}
	}

	return conn, nil
}

func (s *Store) recordHTTPEvent(
	engagementID, action, outcome string,
	details any,
) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := appendAuditTx(
		ctx, tx, engagementID, "",
		"system", "sentinel-http",
		action, "http_request", engagementID,
		outcome, details,
	); err != nil {
		return err
	}

	return tx.Commit()
}
