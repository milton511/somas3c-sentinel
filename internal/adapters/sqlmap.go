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

// SqlmapAdapter wraps the sqlmap binary with a fixed, policy-safe argument set.
type SqlmapAdapter struct {
	Store *store.Store
	Level int
	Risk  int
}

func (a *SqlmapAdapter) Name() string {
	return "sqlmap"
}

func (a *SqlmapAdapter) AllowedTechniques() []string {
	return []string{"T1190"}
}

func (a *SqlmapAdapter) ValidateArgs(ctx context.Context, engagementID string, args []string) error {
	for _, arg := range args {
		if strings.Contains(arg, "--os-shell") || strings.Contains(arg, "--os-pwn") ||
			strings.Contains(arg, "--file-write") || strings.Contains(arg, "../") {
			return fmt.Errorf("sqlmap: disallowed argument %q", arg)
		}
	}
	return nil
}

func (a *SqlmapAdapter) Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error) {
	scopes, err := a.Store.LoadApprovedScopesForEngagement(ctx, engagementID)
	if err != nil {
		return Result{}, fmt.Errorf("sqlmap: load approved scopes: %w", err)
	}
	if !targetInApprovedScope(target, scopes) {
		return Result{}, fmt.Errorf("sqlmap: target %q is not in the approved scope for engagement %s", target, engagementID)
	}

	runCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "sqlmap", "-u", target, "--batch", "--smart",
		"--level", fmt.Sprintf("%d", a.Level), "--risk", fmt.Sprintf("%d", a.Risk), "--flush-session")

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	exitCode := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return Result{}, fmt.Errorf("run sqlmap: %w", err)
		}
	}
	duration := time.Since(start)

	sum := sha256.Sum256([]byte(stdout.String()))
	digest := hex.EncodeToString(sum[:])

	if err := a.Store.AppendToolAudit(ctx, engagementID, taskID, "sqlmap", exitCode, digest, duration); err != nil {
		return Result{}, fmt.Errorf("append tool audit: %w", err)
	}

	return Result{
		Stdout:   []byte(stdout.String()),
		Stderr:   []byte(stderr.String()),
		ExitCode: exitCode,
		Duration: duration,
	}, nil
}

// ParseFindings returns an empty slice for now.
func (a *SqlmapAdapter) ParseFindings(engagementID, taskID string, result Result) ([]store.FindingInput, error) {
	return []store.FindingInput{}, nil
}
