package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"somas3c-sentinel/internal/store"
)

func setupCLIEnvironment(t *testing.T) (string, string, string, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sentinel.db")
	evidenceDir := filepath.Join(t.TempDir(), "evidence")

	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	engagementID, err := s.CreateEngagement(ctx, "test-operator", store.EngagementInput{
		Name:    "CLI engagement",
		Purpose: "CLI test",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	authID, err := s.AddAuthorization(ctx, "test-operator", store.AuthorizationInput{
		EngagementID:   engagementID,
		DocumentRef:    "authorization.pdf",
		DocumentSHA256: strings.Repeat("c", 64),
		SignedBy:       "Test Owner",
		StartsAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveAuthorization(ctx, "test-approver", authID); err != nil {
		t.Fatal(err)
	}
	scopeID, err := s.AddScopeAsset(ctx, "test-operator", store.ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "cli.example",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateEngagement(ctx, "test-approver", engagementID); err != nil {
		t.Fatal(err)
	}
	taskID, err := s.CreateTask(ctx, "test-operator", store.TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "CLI task",
		Phase:           "validation",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatal(err)
	}
	return dbPath, evidenceDir, engagementID, taskID
}

func TestFindingEvidenceCLIWorkflow(t *testing.T) {
	dbPath, evidenceDir, engagementID, taskID := setupCLIEnvironment(t)
	t.Setenv("SENTINEL_DB", dbPath)
	t.Setenv("SENTINEL_EVIDENCE_DIR", evidenceDir)
	ctx := context.Background()

	if err := run([]string{
		"finding", "create",
		"--engagement", engagementID,
		"--task", taskID,
		"--title", "CLI finding",
		"--class", "test",
		"--severity", "low",
		"--actor", "test-operator",
	}); err != nil {
		t.Fatal(err)
	}

	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := s.ListFindings(ctx, engagementID, store.FindingFilter{})
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	findingID := findings[0].ID

	artifactPath := filepath.Join(t.TempDir(), "artifact.txt")
	if err := os.WriteFile(artifactPath, []byte("CLI evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"evidence", "add",
		"--engagement", engagementID,
		"--task", taskID,
		"--findings", findingID,
		"--artifact", artifactPath,
		"--type", "note",
		"--actor", "test-operator",
	}); err != nil {
		t.Fatal(err)
	}

	s, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := s.ListEvidence(ctx, engagementID, store.EvidenceFilter{})
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) != 1 {
		t.Fatalf("evidence = %d, want 1", len(evidence))
	}
	evidenceID := evidence[0].ID

	if err := run([]string{
		"finding", "validate",
		"--engagement", engagementID,
		"--id", findingID,
		"--state", "validated",
		"--actor", "test-reviewer",
	}); err == nil {
		t.Fatal("CLI validation succeeded with pending evidence")
	}

	if err := run([]string{
		"evidence", "approve",
		"--engagement", engagementID,
		"--id", evidenceID,
		"--reason", "reviewed",
		"--actor", "test-approver",
	}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"finding", "validate",
		"--engagement", engagementID,
		"--id", findingID,
		"--state", "validated",
		"--actor", "test-reviewer",
	}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{
		"evidence", "verify",
		"--engagement", engagementID,
		"--id", evidenceID,
	}); err != nil {
		t.Fatal(err)
	}

	s, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := s.GetFinding(ctx, engagementID, findingID)
	s.Close()
	if err != nil {
		t.Fatal(err)
	}
	if finding.ValidationState != store.FindingValidated {
		t.Fatalf("validation state = %q, want validated", finding.ValidationState)
	}
}
