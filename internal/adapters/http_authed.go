package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"somas3c-sentinel/internal/store"
)

// HTTPAdapter performs authenticated HTTP requests against targets inside the
// engagement's approved scope. Authentication is delegated to a Signer.
type HTTPAdapter struct {
	Store    *store.Store
	Signer   Signer
	Method   string
	Endpoint string
}

func (a *HTTPAdapter) Name() string {
	return "http"
}

func (a *HTTPAdapter) AllowedTechniques() []string {
	return []string{"T1190"}
}

func (a *HTTPAdapter) ValidateArgs(ctx context.Context, engagementID string, args []string) error {
	for _, arg := range args {
		u, err := url.Parse(arg)
		if err != nil {
			return fmt.Errorf("http: target %q does not parse as a URL: %w", arg, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("http: target %q has unsupported scheme %q", arg, u.Scheme)
		}
	}
	return nil
}

func (a *HTTPAdapter) Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error) {
	scopes, err := a.Store.LoadApprovedScopesForEngagement(ctx, engagementID)
	if err != nil {
		return Result{}, fmt.Errorf("http: load approved scopes: %w", err)
	}
	if !targetInApprovedScope(target, scopes) {
		return Result{}, fmt.Errorf("http: target %q is not in the approved scope for engagement %s", target, engagementID)
	}

	method := a.Method
	endpoint := a.Endpoint

	body := []byte{}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return Result{}, fmt.Errorf("http: create request: %w", err)
	}

	if err := a.Signer.Sign(req, body); err != nil {
		return Result{}, fmt.Errorf("http: sign request: %w", err)
	}

	client := &http.Client{Timeout: 60 * time.Second}
	start := time.Now()
	resp, err := client.Do(req)
	duration := time.Since(start)
	if err != nil {
		auditErr := a.Store.AppendToolAudit(ctx, engagementID, taskID, "http", 1, "", duration)
		if auditErr != nil {
			return Result{}, errors.Join(fmt.Errorf("http: request failed: %w", err), fmt.Errorf("append tool audit: %w", auditErr))
		}
		return Result{}, fmt.Errorf("http: request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		auditErr := a.Store.AppendToolAudit(ctx, engagementID, taskID, "http", 1, "", duration)
		if auditErr != nil {
			return Result{}, errors.Join(fmt.Errorf("http: read response: %w", err), fmt.Errorf("append tool audit: %w", auditErr))
		}
		return Result{}, fmt.Errorf("http: read response: %w", err)
	}

	respSum := sha256.Sum256(respBody)
	respDigest := hex.EncodeToString(respSum[:])

	exitCode := resp.StatusCode

	if err := a.Store.AppendToolAudit(ctx, engagementID, taskID, "http", exitCode, respDigest, duration); err != nil {
		return Result{}, fmt.Errorf("append tool audit: %w", err)
	}

	return Result{
		Stdout:   respBody,
		ExitCode: exitCode,
		Duration: duration,
	}, nil
}

// ParseFindings returns an empty slice: the HTTP adapter performs single
// authenticated requests and produces no structured findings.
func (a *HTTPAdapter) ParseFindings(engagementID, taskID string, result Result) ([]store.FindingInput, error) {
	return []store.FindingInput{}, nil
}
