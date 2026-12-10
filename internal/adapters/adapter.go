// Package adapters defines the interface every Sentinel tool adapter implements.
//
// Every adapter Run implementation MUST call Store.AppendToolAudit after
// execution so the tool invocation is recorded in the tamper-evident audit chain.
package adapters

import (
	"context"
	"time"
)

// Adapter is implemented by every tool wrapper (nmap, nuclei, ffuf, ...).
type Adapter interface {
	// Name returns the stable identifier of the tool (e.g. "nmap").
	Name() string
	// ValidateArgs rejects arguments that would escape the policy envelope.
	ValidateArgs(ctx context.Context, engagementID string, args []string) error
	// Run executes the tool against target under the given engagement and task.
	Run(ctx context.Context, engagementID, taskID, target string, args []string) (Result, error)
}

// Result is the outcome of a single tool invocation.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}
