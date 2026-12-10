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

// NucleiAdapter wraps the nuclei binary with a fixed, policy-safe argument set.
type NucleiAdapter struct {
	Store    *store.Store
	Severity string
}

func (a *NucleiAdapter) Name() string {
	return "nuclei"
}

func (a *NucleiAdapter) ValidateArgs(ctx context.Context, engagementID string, args []string) error {
	for _, arg := range args {
		if strings.Contains(arg, "--exec") || strings.Contains(arg, "-o ") || strings.Contains(arg, "../") {
			return fmt.Errorf("nuclei: disallowed argument %q", arg)
		}
	}
	return nil
}

func (a *NucleiAdapter) Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error) {
	scopes, err := a.Store.LoadApprovedScopesForEngagement(ctx, engagementID)
	if err != nil {
		return Result{}, fmt.Errorf("nuclei: load approved scopes: %w", err)
	}
	if !targetInApprovedScope(target, scopes) {
		return Result{}, fmt.Errorf("nuclei: target %q is not in the approved scope for engagement %s", target, engagementID)
	}

	runCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "nuclei", "-u", target, "-severity", a.Severity, "-json", "-silent")

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	exitCode := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return Result{}, fmt.Errorf("run nuclei: %w", err)
		}
	}
	duration := time.Since(start)

	sum := sha256.Sum256([]byte(stdout.String()))
	digest := hex.EncodeToString(sum[:])

	if err := a.Store.AppendToolAudit(ctx, engagementID, taskID, "nuclei", exitCode, digest, duration); err != nil {
		return Result{}, fmt.Errorf("append tool audit: %w", err)
	}

	return Result{
		Stdout:   []byte(stdout.String()),
		Stderr:   []byte(stderr.String()),
		ExitCode: exitCode,
		Duration: duration,
	}, nil
}
