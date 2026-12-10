package adapters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func (a *NucleiAdapter) AllowedTechniques() []string {
	return []string{"T1595", "T1190", "T1590"}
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

	cmd := exec.CommandContext(runCtx, "nuclei", "-u", target, "-severity", a.Severity, "-j", "-silent")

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
	// Nuclei exits 1 when it runs successfully but finds no vulnerabilities.
	// Treat that as success unless stderr signals a real error.
	if exitCode == 1 {
		lower := strings.ToLower(stderr.String())
		if !strings.Contains(lower, "error") && !strings.Contains(lower, "fatal") {
			exitCode = 0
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

// nucleiFinding is the subset of a nuclei JSON result line this adapter maps.
type nucleiFinding struct {
	Info struct {
		Name          string `json:"name"`
		Severity      string `json:"severity"`
		Description   string `json:"description"`
		Tags          []string `json:"tags"`
		Classification struct {
			CWE string `json:"cwe"`
		} `json:"classification"`
	} `json:"info"`
}

// ParseFindings decodes each nuclei JSON line from result.Stdout into a
// FindingInput. Blank lines and non-JSON status lines (e.g. "[INF] No
// results found") are skipped; a malformed JSON line is an error.
func (a *NucleiAdapter) ParseFindings(engagementID, taskID string, result Result) ([]store.FindingInput, error) {
	var findings []store.FindingInput
	for _, raw := range strings.Split(string(result.Stdout), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var f nucleiFinding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			return nil, fmt.Errorf("nuclei: parse finding: %w", err)
		}
		class := "unknown"
		if len(f.Info.Tags) > 0 {
			class = f.Info.Tags[0]
		}
		findings = append(findings, store.FindingInput{
			EngagementID:       engagementID,
			TaskID:             taskID,
			Title:              f.Info.Name,
			Description:        f.Info.Description,
			VulnerabilityClass: class,
			Severity:           f.Info.Severity,
			CWE:                f.Info.Classification.CWE,
		})
	}
	return findings, nil
}
