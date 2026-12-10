package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"somas3c-sentinel/internal/store"
)

// HttpxAdapter wraps the httpx binary with a fixed, policy-safe argument set.
type HttpxAdapter struct {
	Store *store.Store
}

func (a *HttpxAdapter) Name() string {
	return "httpx"
}

func (a *HttpxAdapter) AllowedTechniques() []string {
	return []string{"T1595", "T1592"}
}

func (a *HttpxAdapter) ValidateArgs(ctx context.Context, engagementID string, args []string) error {
	for _, arg := range args {
		if strings.Contains(arg, "--output") || strings.Contains(arg, "../") {
			return fmt.Errorf("httpx: disallowed argument %q", arg)
		}
	}
	return nil
}

func (a *HttpxAdapter) Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error) {
	scopes, err := a.Store.LoadApprovedScopesForEngagement(ctx, engagementID)
	if err != nil {
		return Result{}, fmt.Errorf("httpx: load approved scopes: %w", err)
	}
	if !targetInApprovedScope(target, scopes) {
		return Result{}, fmt.Errorf("httpx: target %q is not in the approved scope for engagement %s", target, engagementID)
	}

	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "httpx", "-u", target, "-status-code", "-title", "-tech-detect", "-silent")

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	exitCode := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return Result{}, fmt.Errorf("run httpx: %w", err)
		}
	}
	duration := time.Since(start)

	sum := sha256.Sum256([]byte(stdout.String()))
	digest := hex.EncodeToString(sum[:])

	if err := a.Store.AppendToolAudit(ctx, engagementID, taskID, "httpx", exitCode, digest, duration); err != nil {
		return Result{}, fmt.Errorf("append tool audit: %w", err)
	}

	return Result{
		Stdout:   []byte(stdout.String()),
		Stderr:   []byte(stderr.String()),
		ExitCode: exitCode,
		Duration: duration,
	}, nil
}

// ParseFindings returns an empty slice: httpx is recon-only and produces no
// structured findings.
func (a *HttpxAdapter) ParseFindings(engagementID, taskID string, result Result) ([]store.FindingInput, error) {
	return []store.FindingInput{}, nil
}
