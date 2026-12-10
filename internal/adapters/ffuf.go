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

// FfufAdapter wraps the ffuf binary with a fixed, policy-safe argument set.
type FfufAdapter struct {
	Store    *store.Store
	Wordlist string
}

func (a *FfufAdapter) Name() string {
	return "ffuf"
}

func (a *FfufAdapter) AllowedTechniques() []string {
	return []string{"T1595", "T1083"}
}

func (a *FfufAdapter) ValidateArgs(ctx context.Context, engagementID string, args []string) error {
	for _, arg := range args {
		if strings.Contains(arg, "--output") || strings.Contains(arg, "-o ") || strings.Contains(arg, "../") {
			return fmt.Errorf("ffuf: disallowed argument %q", arg)
		}
	}
	return nil
}

func (a *FfufAdapter) Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error) {
	scopes, err := a.Store.LoadApprovedScopesForEngagement(ctx, engagementID)
	if err != nil {
		return Result{}, fmt.Errorf("ffuf: load approved scopes: %w", err)
	}
	if !targetInApprovedScope(target, scopes) {
		return Result{}, fmt.Errorf("ffuf: target %q is not in the approved scope for engagement %s", target, engagementID)
	}

	runCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	url := target + "/FUZZ"
	cmd := exec.CommandContext(runCtx, "ffuf", "-u", url, "-w", a.Wordlist, "-mc", "200,204,301,302,307,401,403", "-s")

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	exitCode := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return Result{}, fmt.Errorf("run ffuf: %w", err)
		}
	}
	duration := time.Since(start)

	sum := sha256.Sum256([]byte(stdout.String()))
	digest := hex.EncodeToString(sum[:])

	if err := a.Store.AppendToolAudit(ctx, engagementID, taskID, "ffuf", exitCode, digest, duration); err != nil {
		return Result{}, fmt.Errorf("append tool audit: %w", err)
	}

	return Result{
		Stdout:   []byte(stdout.String()),
		Stderr:   []byte(stderr.String()),
		ExitCode: exitCode,
		Duration: duration,
	}, nil
}

// ParseFindings returns an empty slice: ffuf is recon-only and produces no
// structured findings.
func (a *FfufAdapter) ParseFindings(engagementID, taskID string, result Result) ([]store.FindingInput, error) {
	return []store.FindingInput{}, nil
}
