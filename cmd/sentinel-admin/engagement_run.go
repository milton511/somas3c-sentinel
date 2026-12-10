package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"somas3c-sentinel/internal/adapters"
	"somas3c-sentinel/internal/planner"
	"somas3c-sentinel/internal/runner"
)

func runEngagement(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("engagement run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	engagementID := fs.String("engagement-id", "", "Engagement ID")
	initialFindings := fs.String("initial-findings", "", "Path to initial findings JSON file")
	maxIterations := fs.Int("max-iterations", 10, "Maximum planner iterations")
	plannerEndpoint := fs.String("planner-endpoint", "http://127.0.0.1:8080/v1/chat/completions", "OpenAI-compatible planner endpoint")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement-id", *engagementID},
		struct{ name, value string }{"initial-findings", *initialFindings},
	); err != nil {
		return err
	}

	findingsJSON, err := os.ReadFile(*initialFindings)
	if err != nil {
		return fmt.Errorf("read initial findings: %w", err)
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	scopes, err := s.LoadApprovedScopesForEngagement(ctx, *engagementID)
	if err != nil {
		return fmt.Errorf("load approved scopes: %w", err)
	}

	scopeEntries := make([]map[string]string, 0, len(scopes))
	for _, sc := range scopes {
		scopeEntries = append(scopeEntries, map[string]string{
			"kind":  sc.Kind(),
			"value": sc.Value(),
		})
	}
	scopeJSON, err := json.Marshal(scopeEntries)
	if err != nil {
		return fmt.Errorf("marshal approved scopes: %w", err)
	}

	if len(bytes.TrimSpace(findingsJSON)) > 0 {
		var existing []json.RawMessage
		if err := json.Unmarshal(findingsJSON, &existing); err != nil {
			return fmt.Errorf("parse initial findings: %w", err)
		}
		var scopeRaw []json.RawMessage
		if err := json.Unmarshal(scopeJSON, &scopeRaw); err != nil {
			return fmt.Errorf("parse scope entries: %w", err)
		}
		existing = append(existing, scopeRaw...)
		findingsJSON, err = json.Marshal(existing)
		if err != nil {
			return fmt.Errorf("marshal findings: %w", err)
		}
	} else {
		findingsJSON = scopeJSON
	}

	r := &runner.Runner{
		Store: s,
		Planner: &planner.AIPlanner{
			Endpoint: *plannerEndpoint,
			Model:    "rafw007/qwen3.8-27b-redteam:latest",
			Signer:   adapters.NoAuthSigner{},
			Client:   &http.Client{Timeout: 120 * time.Second},
		},
		Adapters:      adapters.DefaultRegistry(s),
		MaxIterations: *maxIterations,
	}

	if err := r.Run(context.Background(), *engagementID, findingsJSON); err != nil {
		return err
	}

	fmt.Println("Engagement run complete:", *engagementID)
	return nil
}
