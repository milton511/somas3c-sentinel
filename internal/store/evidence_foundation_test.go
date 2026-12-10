package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func createFoundationTask(
	t *testing.T,
	s *Store,
	engagementID, authorizationID, scopeID, title string,
) string {
	t.Helper()
	taskID, err := s.CreateTask(context.Background(), "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authorizationID,
		Title:           title,
		Phase:           "validation",
		Priority:        60,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatal(err)
	}
	return taskID
}

func scopeAssetID(t *testing.T, s *Store, scopeID string) string {
	t.Helper()
	var assetID string
	if err := s.db.QueryRow(
		"SELECT asset_id FROM scope_assets WHERE id = ?", scopeID,
	).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	return assetID
}

func writeArtifact(t *testing.T, content []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	filename := filepath.Join(dir, "artifact.bin")
	if err := os.WriteFile(filename, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, filename
}

func TestFindingEvidenceApprovalAndValidation(t *testing.T) {
	s, engagementID, authorizationID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()
	taskID := createFoundationTask(t, s, engagementID, authorizationID, scopeID, "Evidence test")
	assetID := scopeAssetID(t, s, scopeID)

	findingID, err := s.CreateFinding(ctx, CreateFindingInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		TaskID:             taskID,
		AssetID:            assetID,
		Title:              "Missing security header",
		Description:        "The response omitted a required security header.",
		VulnerabilityClass: "security_misconfiguration",
		Severity:           "low",
		Confidence:         0.7,
	})
	if err != nil {
		t.Fatal(err)
	}

	finding, err := s.GetFinding(ctx, engagementID, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Status != FindingCandidate || finding.ValidationState != FindingSuspected {
		t.Fatalf("unexpected initial finding state: %#v", finding)
	}

	if err := s.UpdateFindingValidation(
		ctx, "test-reviewer", engagementID, findingID, FindingValidated, "initial", "",
	); err == nil {
		t.Fatal("validation succeeded without approved evidence")
	}

	content := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nproof")
	evidenceRoot := t.TempDir()
	_, sourcePath := writeArtifact(t, content)
	artifact, err := StoreEvidenceArtifact(evidenceRoot, sourcePath)
	if err != nil {
		t.Fatal(err)
	}

	evidenceID, err := s.CreateEvidence(ctx, CreateEvidenceInput{
		ActorID:      "test-operator",
		EngagementID: engagementID,
		TaskID:       taskID,
		FindingIDs:   []string{findingID},
		StorageKey:   artifact.StorageKey,
		SHA256:       artifact.SHA256,
		SizeBytes:    artifact.SizeBytes,
		MediaType:    "text/plain",
		EvidenceType: "http_response",
		CollectedAt:  time.Now().UTC(),
		MetadataJSON: json.RawMessage(`{"request":"GET /"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.UpdateFindingValidation(
		ctx, "test-reviewer", engagementID, findingID, FindingValidated, "still pending", "",
	); err == nil {
		t.Fatal("validation succeeded with unapproved evidence")
	}

	if err := s.ApproveEvidence(
		ctx, "test-approver", engagementID, evidenceID, "reviewed artifact", evidenceRoot,
	); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateFindingValidation(
		ctx, "test-reviewer", engagementID, findingID, FindingValidated,
		"artifact reviewed", evidenceRoot,
	); err != nil {
		t.Fatal(err)
	}

	finding, err = s.GetFinding(ctx, engagementID, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.ValidationState != FindingValidated {
		t.Fatalf("validation state = %q, want validated", finding.ValidationState)
	}
	if len(finding.EvidenceIDs) != 1 || finding.EvidenceIDs[0] != evidenceID {
		t.Fatalf("unexpected evidence links: %#v", finding.EvidenceIDs)
	}
	findings, err := s.ListFindings(ctx, engagementID, FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || len(findings[0].EvidenceIDs) != 1 {
		t.Fatalf("unexpected listed findings: %#v", findings)
	}

	integrity, err := s.VerifyEvidence(ctx, engagementID, evidenceID, bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if !integrity.Matches {
		t.Fatalf("evidence did not verify: %#v", integrity)
	}
	tampered := append([]byte(nil), content...)
	tampered[0] ^= 0xff
	integrity, err = s.VerifyEvidence(ctx, engagementID, evidenceID, bytes.NewReader(tampered))
	if err != nil {
		t.Fatal(err)
	}
	if integrity.Matches {
		t.Fatal("tampered evidence verified")
	}

	if _, err := s.db.Exec(
		"UPDATE evidence_objects SET size_bytes = size_bytes + 1 WHERE id = ?", evidenceID,
	); err == nil {
		t.Fatal("evidence content update was allowed")
	}
	if _, err := s.db.Exec(
		"DELETE FROM evidence_objects WHERE id = ?", evidenceID,
	); err == nil {
		t.Fatal("evidence delete was allowed")
	}
	if _, err := s.db.Exec(`
		UPDATE finding_evidence SET relationship = 'contradicts'
		WHERE finding_id = ? AND evidence_id = ?
	`, findingID, evidenceID); err == nil {
		t.Fatal("finding evidence update was allowed")
	}
	if _, err := s.db.Exec(`
		DELETE FROM finding_evidence WHERE finding_id = ? AND evidence_id = ?
	`, findingID, evidenceID); err == nil {
		t.Fatal("finding evidence delete was allowed")
	}
	if _, err := s.db.Exec(`
		UPDATE evidence_objects SET approval_status = 'pending' WHERE id = ?
	`, evidenceID); err == nil {
		t.Fatal("evidence approval regression was allowed")
	}

	stored, err := OpenEvidenceArtifact(evidenceRoot, artifact.StorageKey)
	if err != nil {
		t.Fatal(err)
	}
	storedInfo, err := stored.Stat()
	if err != nil {
		stored.Close()
		t.Fatal(err)
	}
	if storedInfo.Mode().Perm() != 0o600 {
		stored.Close()
		t.Fatalf("stored evidence permissions = %o, want 600", storedInfo.Mode().Perm())
	}
	stored.Close()
	if _, err := OpenEvidenceArtifact(evidenceRoot, "../"+artifact.StorageKey); err == nil {
		t.Fatal("path traversal storage key was accepted")
	}

	history, err := s.ListFindingHistory(ctx, engagementID, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) < 2 {
		t.Fatalf("finding history entries = %d, want at least 2", len(history))
	}
	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestFindingRequiresApprovedTaskScope(t *testing.T) {
	s, engagementID, authorizationID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()
	taskID := createFoundationTask(t, s, engagementID, authorizationID, scopeID, "Scope test")

	otherScopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "outside-task.example",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "test-approver", otherScopeID); err != nil {
		t.Fatal(err)
	}
	otherAssetID := scopeAssetID(t, s, otherScopeID)

	if _, err := s.CreateFinding(ctx, CreateFindingInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		TaskID:             taskID,
		AssetID:            otherAssetID,
		Title:              "Out of scope finding",
		VulnerabilityClass: "test",
		Severity:           "low",
	}); err == nil {
		t.Fatal("finding was created for an asset outside the task scope")
	}
}

func TestEvidenceFindingCrossEngagementRejected(t *testing.T) {
	s, engagementID, authorizationID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()
	taskID := createFoundationTask(t, s, engagementID, authorizationID, scopeID, "First engagement")

	content := []byte("evidence")
	evidenceRoot := t.TempDir()
	_, sourcePath := writeArtifact(t, content)
	artifact, err := StoreEvidenceArtifact(evidenceRoot, sourcePath)
	if err != nil {
		t.Fatal(err)
	}

	secondEngagementID, err := s.CreateEngagement(ctx, "test-operator", EngagementInput{
		Name:    "Second engagement",
		Purpose: "Isolation test",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	secondAuthID, err := s.AddAuthorization(ctx, "test-operator", AuthorizationInput{
		EngagementID:   secondEngagementID,
		DocumentRef:    "authorization.pdf",
		DocumentSHA256: strings.Repeat("b", 64),
		SignedBy:       "Test Owner",
		StartsAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveAuthorization(ctx, "test-approver", secondAuthID); err != nil {
		t.Fatal(err)
	}
	secondScopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: secondEngagementID,
		Kind:         "domain",
		Value:        "second.example",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "test-approver", secondScopeID); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateEngagement(ctx, "test-approver", secondEngagementID); err != nil {
		t.Fatal(err)
	}
	secondTaskID := createFoundationTask(
		t, s, secondEngagementID, secondAuthID, secondScopeID, "Second task",
	)
	secondAssetID := scopeAssetID(t, s, secondScopeID)
	secondFindingID, err := s.CreateFinding(ctx, CreateFindingInput{
		ActorID:            "test-operator",
		EngagementID:       secondEngagementID,
		TaskID:             secondTaskID,
		AssetID:            secondAssetID,
		Title:              "Second finding",
		VulnerabilityClass: "test",
		Severity:           "low",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.CreateEvidence(ctx, CreateEvidenceInput{
		ActorID:      "test-operator",
		EngagementID: engagementID,
		TaskID:       taskID,
		FindingIDs:   []string{secondFindingID},
		StorageKey:   artifact.StorageKey,
		SHA256:       artifact.SHA256,
		SizeBytes:    artifact.SizeBytes,
		MediaType:    "text/plain",
		EvidenceType: "note",
		CollectedAt:  now,
	}); err == nil {
		t.Fatal("cross-engagement evidence link was accepted")
	}
}

func TestToolObservationHypothesisProvenance(t *testing.T) {
	s, engagementID, authorizationID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()
	taskID := createFoundationTask(t, s, engagementID, authorizationID, scopeID, "Assessment test")
	assetID := scopeAssetID(t, s, scopeID)

	invocationID, err := s.StartToolInvocation(ctx, StartToolInvocationInput{
		ActorID:        "worker-1",
		EngagementID:   engagementID,
		TaskID:         taskID,
		Adapter:        "http",
		ToolName:       "manual-http-check",
		ToolVersion:    "1.0",
		ActionClass:    "http_get",
		Target:         "https://task-lab.example/",
		PolicyDecision: "allow",
		ArgumentsJSON: json.RawMessage(`{
			"password":"hunter2",
			"headers":{"Authorization":"Bearer secret-token"},
			"safe":"visible"
		}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	invocation, err := s.GetToolInvocation(ctx, engagementID, invocationID)
	if err != nil {
		t.Fatal(err)
	}
	arguments := string(invocation.ArgumentsJSON)
	if strings.Contains(arguments, "hunter2") || strings.Contains(arguments, "secret-token") {
		t.Fatalf("arguments were not sanitized: %s", arguments)
	}
	if !strings.Contains(arguments, "[REDACTED]") || !strings.Contains(arguments, "visible") {
		t.Fatalf("unexpected sanitized arguments: %s", arguments)
	}

	exitCode := 0
	if err := s.FinishToolInvocation(ctx, FinishToolInvocationInput{
		ActorID:         "worker-1",
		EngagementID:    engagementID,
		InvocationID:    invocationID,
		ExecutionStatus: "succeeded",
		ExitCode:        &exitCode,
		ResultSummary:   "status=200",
	}); err != nil {
		t.Fatal(err)
	}
	invocation, err = s.GetToolInvocation(ctx, engagementID, invocationID)
	if err != nil {
		t.Fatal(err)
	}
	if invocation.ExecutionStatus != "succeeded" ||
		invocation.ExitCode == nil ||
		*invocation.ExitCode != 0 {
		t.Fatalf("unexpected finished invocation: %#v", invocation)
	}
	if _, err := s.db.Exec(
		"UPDATE tool_invocations SET tool_name = 'tampered' WHERE id = ?", invocationID,
	); err == nil {
		t.Fatal("tool invocation identity update was allowed")
	}

	failedID, err := s.StartToolInvocation(ctx, StartToolInvocationInput{
		ActorID:        "worker-1",
		EngagementID:   engagementID,
		TaskID:         taskID,
		Adapter:        "http",
		ToolName:       "manual-http-check",
		ActionClass:    "http_get",
		PolicyDecision: "allow",
	})
	if err != nil {
		t.Fatal(err)
	}
	failedExit := 2
	if err := s.FinishToolInvocation(ctx, FinishToolInvocationInput{
		ActorID:         "worker-1",
		EngagementID:    engagementID,
		InvocationID:    failedID,
		ExecutionStatus: "failed",
		ExitCode:        &failedExit,
		ErrorSummary:    "connection failed",
	}); err != nil {
		t.Fatal(err)
	}
	failedInvocation, err := s.GetToolInvocation(ctx, engagementID, failedID)
	if err != nil {
		t.Fatal(err)
	}
	if failedInvocation.ExecutionStatus != "failed" ||
		failedInvocation.ExitCode == nil ||
		*failedInvocation.ExitCode != 2 {
		t.Fatalf("unexpected failed invocation: %#v", failedInvocation)
	}

	observationID, err := s.CreateObservation(ctx, CreateObservationInput{
		ActorID:          "test-operator",
		EngagementID:     engagementID,
		TaskID:           taskID,
		AssetID:          assetID,
		ToolInvocationID: invocationID,
		Source:           "http",
		ObservationType:  "response_header",
		Value:            "Server: test",
		Confidence:       0.9,
	})
	if err != nil {
		t.Fatal(err)
	}
	secondObservationID, err := s.CreateObservation(ctx, CreateObservationInput{
		ActorID:         "test-operator",
		EngagementID:    engagementID,
		TaskID:          taskID,
		AssetID:         assetID,
		Source:          "manual",
		ObservationType: "note",
		Value:           "Conflicting manual note",
		Confidence:      0.4,
	})
	if err != nil {
		t.Fatal(err)
	}

	hypothesisID, err := s.CreateHypothesis(ctx, CreateHypothesisInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		TaskID:             taskID,
		AssetID:            assetID,
		Title:              "Header mismatch may indicate proxy",
		VulnerabilityClass: "misconfiguration",
		Confidence:         0.6,
		ObservationIDs:     []string{observationID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LinkHypothesisObservation(
		ctx, "test-operator", engagementID, hypothesisID, secondObservationID, "contradicts",
	); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateHypothesisStatus(
		ctx, "test-reviewer", engagementID, hypothesisID, HypothesisConfirmed, "test evidence",
	); err != nil {
		t.Fatal(err)
	}

	hypothesis, err := s.GetHypothesis(ctx, engagementID, hypothesisID)
	if err != nil {
		t.Fatal(err)
	}
	if hypothesis.Status != HypothesisConfirmed || len(hypothesis.Observations) != 2 {
		t.Fatalf("unexpected hypothesis: %#v", hypothesis)
	}
	hypotheses, err := s.ListHypotheses(ctx, engagementID, HypothesisFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(hypotheses) != 1 || len(hypotheses[0].Observations) != 2 {
		t.Fatalf("unexpected listed hypotheses: %#v", hypotheses)
	}
	findings, err := s.ListFindings(ctx, engagementID, FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("confirmed hypothesis created %d findings automatically", len(findings))
	}
	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRetestAppendOnlyHistoryAndStatus(t *testing.T) {
	s, engagementID, authorizationID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()
	taskID := createFoundationTask(t, s, engagementID, authorizationID, scopeID, "Retest test")
	assetID := scopeAssetID(t, s, scopeID)

	findingID, err := s.CreateFinding(ctx, CreateFindingInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		TaskID:             taskID,
		AssetID:            assetID,
		Title:              "Retest target",
		VulnerabilityClass: "test",
		Severity:           "medium",
	})
	if err != nil {
		t.Fatal(err)
	}

	statusAfter := FindingRetestRequired
	retestID, err := s.RecordRetest(ctx, RecordRetestInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		FindingID:          findingID,
		TaskID:             taskID,
		Result:             "reproduced",
		Notes:              "still reproducible",
		TestedBy:           "test-retester",
		FindingStatusAfter: &statusAfter,
	})
	if err != nil {
		t.Fatal(err)
	}
	statusAfter = FindingFixed
	if _, err := s.RecordRetest(ctx, RecordRetestInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		FindingID:          findingID,
		Result:             "not_reproduced",
		Notes:              "fixed",
		TestedBy:           "test-retester",
		FindingStatusAfter: &statusAfter,
	}); err != nil {
		t.Fatal(err)
	}

	finding, err := s.GetFinding(ctx, engagementID, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Status != FindingFixed {
		t.Fatalf("finding status = %q, want fixed", finding.Status)
	}
	retests, err := s.ListRetests(ctx, engagementID, RetestFilter{FindingID: findingID})
	if err != nil {
		t.Fatal(err)
	}
	if len(retests) != 2 {
		t.Fatalf("retests = %d, want 2", len(retests))
	}
	if _, err := s.db.Exec("UPDATE retests SET notes = 'tampered' WHERE id = ?", retestID); err == nil {
		t.Fatal("retest update was allowed")
	}
	if _, err := s.db.Exec("DELETE FROM retests WHERE id = ?", retestID); err == nil {
		t.Fatal("retest delete was allowed")
	}
	history, err := s.ListFindingHistory(ctx, engagementID, findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) < 3 {
		t.Fatalf("finding history entries = %d, want at least 3", len(history))
	}
	if _, err := s.VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationV6BackfillsFindingValidationState(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-v5.db")

	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if _, err := legacyDB.ExecContext(ctx, string(schema)); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	for _, migration := range []string{
		"migrations/002_execution_control.sql",
		"migrations/003_request_reservations.sql",
		"migrations/004_request_budgets.sql",
		"migrations/005_asset_intelligence.sql",
	} {
		content, err := schemaFS.ReadFile(migration)
		if err != nil {
			legacyDB.Close()
			t.Fatal(err)
		}
		if _, err := legacyDB.ExecContext(ctx, string(content)); err != nil {
			legacyDB.Close()
			t.Fatal(err)
		}
	}
	if _, err := legacyDB.ExecContext(ctx, "PRAGMA user_version = 5"); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if _, err := legacyDB.ExecContext(ctx, `
		INSERT INTO engagements (id, name, created_at, updated_at)
		VALUES ('legacy-engagement', 'Legacy', '2026-01-01T00:00:00Z',
		        '2026-01-01T00:00:00Z');
		INSERT INTO authorizations (
			id, engagement_id, document_ref, document_sha256, signed_by,
			starts_at, expires_at, created_at
		) VALUES (
			'legacy-auth', 'legacy-engagement', 'authorization.pdf',
			'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
			'Legacy Owner', '2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z',
			'2026-01-01T00:00:00Z'
		);
		INSERT INTO tasks (
			id, engagement_id, authorization_id, title, phase, created_at, updated_at
		) VALUES (
			'legacy-task', 'legacy-engagement', 'legacy-auth', 'Legacy task',
			'validation', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
		);
		INSERT INTO findings (
			id, task_id, title, description, vulnerability_class,
			severity, status, created_at, updated_at
		) VALUES
			('finding-validated', 'legacy-task', 'validated', '', 'test',
			 'low', 'validated', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
			('finding-false-positive', 'legacy-task', 'false positive', '', 'test',
			 'low', 'false_positive', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
			('finding-candidate', 'legacy-task', 'candidate', '', 'test',
			 'low', 'candidate', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
	`); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != schemaVersion {
		t.Fatalf("schema version = %d, want %d", version, schemaVersion)
	}

	for findingID, want := range map[string]string{
		"finding-validated":      "suspected",
		"finding-false-positive": "rejected",
		"finding-candidate":      "suspected",
	} {
		var got string
		if err := s.db.QueryRowContext(ctx,
			"SELECT validation_state FROM findings WHERE id = ?", findingID,
		).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s validation_state = %q, want %q", findingID, got, want)
		}
	}

	var triggerCount int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'trigger' AND name = 'retests_no_update'
	`).Scan(&triggerCount); err != nil {
		t.Fatal(err)
	}
	if triggerCount != 1 {
		t.Fatal("retests_no_update trigger was not installed")
	}
}
