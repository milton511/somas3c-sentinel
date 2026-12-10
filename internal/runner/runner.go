// Package runner drives the plan-act loop: it asks the planner for the next
// intents, executes each one through its adapter, and folds the results back
// into the findings until the planner has nothing left to do.
package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"

	"somas3c-sentinel/internal/adapters"
	"somas3c-sentinel/internal/planner"
	"somas3c-sentinel/internal/store"
)

// Runner executes planned intents against the registered tool adapters.
type Runner struct {
	Store         *store.Store
	Planner       *planner.AIPlanner
	Adapters      map[string]adapters.Adapter
	MaxIterations int
}

// Run loops up to MaxIterations: plan, execute each intent through its
// adapter, and append the result summary to the findings. It returns nil when
// the planner reports no further intents or the iteration budget is spent.
func (r *Runner) Run(ctx context.Context, engagementID string, initialFindingsJSON []byte) error {
	findingsJSON := initialFindingsJSON
	if len(findingsJSON) == 0 {
		findingsJSON = []byte("[]")
	}

	maxIterations := r.MaxIterations
	if maxIterations <= 0 {
		maxIterations = 1
	}

	for iteration := 0; iteration < maxIterations; iteration++ {
		intents, err := r.Planner.Plan(ctx, findingsJSON)
		if err != nil {
			return fmt.Errorf("plan iteration %d: %w", iteration+1, err)
		}
		if len(intents) == 0 {
			return nil
		}

		for _, intent := range intents {
			adapter, ok := r.Adapters[intent.Tool]
			if !ok {
				log.Printf("runner: no adapter registered for tool %q (intent %q); skipping", intent.Tool, intent.Description)
				continue
			}

			if intent.Technique != "" && !adapters.TechniqueAllowed(adapter, intent.Technique) {
				log.Printf("runner: technique %q not allowed by adapter %q (intent %q); skipping", intent.Technique, intent.Tool, intent.Description)
				continue
			}

			result, err := adapter.Run(ctx, engagementID, intent.ID, intent.Target, nil)
			if err != nil {
				return fmt.Errorf("run tool %q for intent %q: %w", intent.Tool, intent.ID, err)
			}

			summary, err := json.Marshal(map[string]any{
				"tool":       intent.Tool,
				"target":     intent.Target,
				"exit_code":  result.ExitCode,
				"stdout":     string(result.Stdout),
				"stderr":     string(result.Stderr),
				"stdout_sha": sha256Hex(result.Stdout),
			})
			if err != nil {
				return fmt.Errorf("encode result summary for tool %q: %w", intent.Tool, err)
			}

			findingsJSON, err = appendFinding(findingsJSON, summary)
			if err != nil {
				return fmt.Errorf("append result summary for tool %q: %w", intent.Tool, err)
			}
		}
	}
	return nil
}

func appendFinding(findingsJSON, summary []byte) ([]byte, error) {
	var findings []json.RawMessage
	if err := json.Unmarshal(findingsJSON, &findings); err != nil {
		return nil, fmt.Errorf("decode findings: %w", err)
	}
	findings = append(findings, summary)
	return json.Marshal(findings)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
