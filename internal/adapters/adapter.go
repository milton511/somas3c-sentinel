// Package adapters defines the interface every Sentinel tool adapter implements.
//
// Every adapter Run implementation MUST call Store.AppendToolAudit after
// execution so the tool invocation is recorded in the tamper-evident audit chain.
package adapters

import (
	"context"
	"time"

	"somas3c-sentinel/internal/store"
)

// Adapter is implemented by every tool wrapper (nmap, nuclei, ffuf, ...).
type Adapter interface {
	// Name returns the stable identifier of the tool (e.g. "nmap").
	Name() string
	// ValidateArgs rejects arguments that would escape the policy envelope.
	ValidateArgs(ctx context.Context, engagementID string, args []string) error
	// Run executes the tool against target under the given engagement and task.
	Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error)
	// AllowedTechniques returns the MITRE ATT&CK technique IDs the adapter supports.
	AllowedTechniques() []string
	// ParseFindings converts a tool Result into structured findings for the
	// given engagement and task. Recon-only tools return an empty slice.
	ParseFindings(engagementID, taskID string, result Result) ([]store.FindingInput, error)
}

// TechniqueAllowed reports whether technique is in adapter.AllowedTechniques(),
// or true when the adapter declares no techniques (empty list).
func TechniqueAllowed(adapter Adapter, technique string) bool {
	allowed := adapter.AllowedTechniques()
	if len(allowed) == 0 {
		return true
	}
	for _, id := range allowed {
		if id == technique {
			return true
		}
	}
	return false
}

// Result is the outcome of a single tool invocation.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}
