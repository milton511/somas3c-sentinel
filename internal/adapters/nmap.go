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

// NmapAdapter wraps the nmap binary with a fixed, policy-safe argument set.
type NmapAdapter struct {
	Store *store.Store
	Ports []int
}

func (a *NmapAdapter) Name() string {
	return "nmap"
}

func (a *NmapAdapter) AllowedTechniques() []string {
	return []string{"T1046", "T1595"}
}

func (a *NmapAdapter) ValidateArgs(ctx context.Context, engagementID string, args []string) error {
	for _, arg := range args {
		if strings.Contains(arg, "--script") || strings.Contains(arg, "-oN") || strings.Contains(arg, "../") {
			return fmt.Errorf("nmap: disallowed argument %q", arg)
		}
	}
	return nil
}

func (a *NmapAdapter) Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error) {
	ports := make([]string, len(a.Ports))
	for i, p := range a.Ports {
		ports[i] = fmt.Sprintf("%d", p)
	}

	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "nmap", "-sT", "-Pn", "-p", strings.Join(ports, ","), target)

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	exitCode := 0
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return Result{}, fmt.Errorf("run nmap: %w", err)
		}
	}
	duration := time.Since(start)

	sum := sha256.Sum256([]byte(stdout.String()))
	digest := hex.EncodeToString(sum[:])

	if err := a.Store.AppendToolAudit(ctx, engagementID, taskID, "nmap", exitCode, digest, duration); err != nil {
		return Result{}, fmt.Errorf("append tool audit: %w", err)
	}

	return Result{
		Stdout:   []byte(stdout.String()),
		Stderr:   []byte(stderr.String()),
		ExitCode: exitCode,
		Duration: duration,
	}, nil
}

// ParseFindings returns an empty slice: nmap is recon-only and produces no
// structured findings.
func (a *NmapAdapter) ParseFindings(engagementID, taskID string, result Result) ([]store.FindingInput, error) {
	return []store.FindingInput{}, nil
}
