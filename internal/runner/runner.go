// Package runner drives the plan-act loop: it asks the planner for the next
// intents, executes each one through its adapter, and folds the results back
// into the findings until the planner has nothing left to do.
package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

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

			taskID := intent.ID
			if taskID == "" {
				created, err := r.ensureTask(ctx, engagementID, intent.Description)
				if err != nil {
					log.Printf("runner: skipping intent %q: ensure task: %v", intent.Description, err)
					continue
				}
				taskID = created
			}

			result, err := adapter.Run(ctx, engagementID, taskID, intent.Target, nil)
			if err != nil {
				return fmt.Errorf("run tool %q for intent %q: %w", intent.Tool, taskID, err)
			}

			if err := r.recordFindings(ctx, adapter, engagementID, taskID, result); err != nil {
				return err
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

// ensureTask creates a store task for an intent that did not arrive with a
// task ID. It resolves the engagement's active approved authorization and
// approved scope assets, then records a validation-phase task whose title is
// the intent description truncated to 200 characters.
func (r *Runner) ensureTask(ctx context.Context, engagementID, description string) (string, error) {
	if r.Store == nil {
		return "", errors.New("runner has no store to create a task")
	}

	authorizationID, err := r.Store.LoadApprovedAuthorizationID(ctx, engagementID)
	if err != nil {
		return "", fmt.Errorf("load approved authorization: %w", err)
	}

	scopeAssetIDs, err := r.Store.LoadApprovedScopeAssetIDs(ctx, engagementID)
	if err != nil {
		return "", fmt.Errorf("load approved scope assets: %w", err)
	}
	if len(scopeAssetIDs) == 0 {
		return "", errors.New("engagement has no approved scope assets")
	}

	title := truncateTitle(description)

	taskID, err := r.Store.CreateTask(ctx, "runner", store.TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authorizationID,
		Title:           title,
		Phase:           "validation",
		Priority:        50,
		ScopeAssetIDs:   scopeAssetIDs,
	})
	if err != nil {
		return "", fmt.Errorf("create task: %w", err)
	}
	return taskID, nil
}

// truncateTitle caps a task title at 200 characters, falling back to a stable
// placeholder when the description is empty so the store's non-empty title
// check is satisfied.
func truncateTitle(description string) string {
	title := strings.TrimSpace(description)
	if title == "" {
		title = "runner intent"
	}
	if len(title) > 200 {
		title = title[:200]
	}
	return title
}

// recordFindings parses the tool result into structured findings and records
// each one in the store. A finding whose task does not exist is skipped with a
// logged warning rather than failing the run.
func (r *Runner) recordFindings(
	ctx context.Context,
	adapter adapters.Adapter,
	engagementID, taskID string,
	result adapters.Result,
) error {
	if r.Store == nil {
		return nil
	}

	findings, err := adapter.ParseFindings(engagementID, taskID, result)
	if err != nil {
		return fmt.Errorf("parse findings for tool %q: %w", adapter.Name(), err)
	}

	for _, in := range findings {
		findingID, err := r.Store.CreateFinding(ctx, store.CreateFindingInput{
			ActorID:            "runner",
			EngagementID:       in.EngagementID,
			TaskID:             in.TaskID,
			AssetID:            in.AssetID,
			HypothesisID:       in.HypothesisID,
			Title:              in.Title,
			Description:        in.Description,
			VulnerabilityClass: in.VulnerabilityClass,
			Severity:           in.Severity,
			Confidence:         in.Confidence,
			CWE:                in.CWE,
			CVSSVector:         in.CVSSVector,
			Remediation:        in.Remediation,
		})
		if err != nil {
			if errors.Is(err, store.ErrTaskNotFound) {
				log.Printf("runner: skipping finding %q for task %q: task does not exist", in.Title, in.TaskID)
				continue
			}
			return fmt.Errorf("create finding %q for tool %q: %w", in.Title, adapter.Name(), err)
		}
		log.Printf("runner: created finding %s for tool %q (task %s)", findingID, adapter.Name(), in.TaskID)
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
