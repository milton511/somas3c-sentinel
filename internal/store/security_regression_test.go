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

type evidenceFixture struct {
	store        *Store
	engagementID string
	taskID       string
	assetID      string
	findingID    string
	evidenceID   string
	root         string
	artifactPath string
	content      []byte
}

func newEvidenceFixture(t *testing.T) evidenceFixture {
	t.Helper()
	s, engagementID, authorizationID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()
	taskID := createFoundationTask(t, s, engagementID, authorizationID, scopeID, "Security regression")
	assetID := scopeAssetID(t, s, scopeID)

	findingID, err := s.CreateFinding(ctx, CreateFindingInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		TaskID:             taskID,
		AssetID:            assetID,
		Title:              "Regression finding",
		Description:        "Test fixture",
		VulnerabilityClass: "test",
		Severity:           "low",
		Confidence:         0.5,
	})
	if err != nil {
		t.Fatal(err)
	}

	content := []byte("evidence fixture content")
	root := t.TempDir()
	_, sourcePath := writeArtifact(t, content)
	artifact, err := StoreEvidenceArtifact(root, sourcePath)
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
		EvidenceType: "note",
		CollectedAt:  time.Now().UTC(),
		MetadataJSON: json.RawMessage(`{"safe":"visible"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	return evidenceFixture{
		store:        s,
		engagementID: engagementID,
		taskID:       taskID,
		assetID:      assetID,
		findingID:    findingID,
		evidenceID:   evidenceID,
		root:         root,
		artifactPath: filepath.Join(root, filepath.FromSlash(artifact.StorageKey)),
		content:      content,
	}
}

func TestEvidenceApprovalAndValidationRequireIntactArtifact(t *testing.T) {
	t.Run("missing before approval", func(t *testing.T) {
		fx := newEvidenceFixture(t)
		ctx := context.Background()
		if err := os.Remove(fx.artifactPath); err != nil {
			t.Fatal(err)
		}
		if err := fx.store.ApproveEvidence(
			ctx, "reviewer", fx.engagementID, fx.evidenceID, "reviewed", fx.root,
		); err == nil {
			t.Fatal("approval succeeded without the artifact")
		}
		evidence, err := fx.store.GetEvidence(ctx, fx.engagementID, fx.evidenceID)
		if err != nil {
			t.Fatal(err)
		}
		if evidence.ApprovalStatus != "pending" {
			t.Fatalf("approval status = %q, want pending", evidence.ApprovalStatus)
		}
	})

	t.Run("deleted after approval", func(t *testing.T) {
		fx := newEvidenceFixture(t)
		ctx := context.Background()
		if err := fx.store.ApproveEvidence(
			ctx, "reviewer", fx.engagementID, fx.evidenceID, "reviewed", fx.root,
		); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(fx.artifactPath); err != nil {
			t.Fatal(err)
		}
		if err := fx.store.UpdateFindingValidation(
			ctx, "reviewer", fx.engagementID, fx.findingID,
			FindingValidated, "artifact reviewed", fx.root,
		); err == nil {
			t.Fatal("validation succeeded after the artifact was deleted")
		}
		assertFindingSuspected(t, fx)
	})

	t.Run("truncated after approval", func(t *testing.T) {
		fx := newEvidenceFixture(t)
		ctx := context.Background()
		if err := fx.store.ApproveEvidence(
			ctx, "reviewer", fx.engagementID, fx.evidenceID, "reviewed", fx.root,
		); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fx.artifactPath, fx.content[:4], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := fx.store.UpdateFindingValidation(
			ctx, "reviewer", fx.engagementID, fx.findingID,
			FindingValidated, "artifact reviewed", fx.root,
		); err == nil {
			t.Fatal("validation succeeded for a truncated artifact")
		}
		assertFindingSuspected(t, fx)
	})

	t.Run("replaced after approval", func(t *testing.T) {
		fx := newEvidenceFixture(t)
		ctx := context.Background()
		if err := fx.store.ApproveEvidence(
			ctx, "reviewer", fx.engagementID, fx.evidenceID, "reviewed", fx.root,
		); err != nil {
			t.Fatal(err)
		}
		replacement := bytes.Repeat([]byte("x"), len(fx.content))
		if err := os.WriteFile(fx.artifactPath, replacement, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := fx.store.UpdateFindingValidation(
			ctx, "reviewer", fx.engagementID, fx.findingID,
			FindingValidated, "artifact reviewed", fx.root,
		); err == nil {
			t.Fatal("validation succeeded for a replaced artifact")
		}
		assertFindingSuspected(t, fx)
	})
}

func assertFindingSuspected(t *testing.T, fx evidenceFixture) {
	t.Helper()
	finding, err := fx.store.GetFinding(context.Background(), fx.engagementID, fx.findingID)
	if err != nil {
		t.Fatal(err)
	}
	if finding.ValidationState != FindingSuspected {
		t.Fatalf("validation state = %q, want suspected", finding.ValidationState)
	}
}

func TestStoreEvidenceArtifactDoesNotOverwriteCorruptObject(t *testing.T) {
	root := t.TempDir()
	_, sourcePath := writeArtifact(t, []byte("original artifact"))
	artifact, err := StoreEvidenceArtifact(root, sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !artifact.Created {
		t.Fatal("new artifact was not marked created")
	}
	artifactPath := filepath.Join(root, filepath.FromSlash(artifact.StorageKey))
	if err := os.WriteFile(artifactPath, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StoreEvidenceArtifact(root, sourcePath); err == nil {
		t.Fatal("corrupt content-addressed object was overwritten")
	}
	stored, err := os.ReadFile(artifactPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != "corrupt" {
		t.Fatalf("corrupt object changed to %q", stored)
	}
	if err := RemoveEvidenceArtifact(root, artifact.StorageKey); err != nil {
		t.Fatal(err)
	}
	restored, err := StoreEvidenceArtifact(root, sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !restored.Created {
		t.Fatal("restored artifact was not marked created")
	}
}

func TestRemoveUnreferencedEvidenceArtifact(t *testing.T) {
	fx := newEvidenceFixture(t)
	ctx := context.Background()
	evidence, err := fx.store.GetEvidence(ctx, fx.engagementID, fx.evidenceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.store.RemoveUnreferencedEvidenceArtifact(
		ctx, fx.root, evidence.StorageKey,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fx.artifactPath); err != nil {
		t.Fatal("referenced artifact was removed")
	}

	root := t.TempDir()
	_, sourcePath := writeArtifact(t, []byte("orphan artifact"))
	orphan, err := StoreEvidenceArtifact(root, sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	orphanPath := filepath.Join(root, filepath.FromSlash(orphan.StorageKey))
	if err := fx.store.RemoveUnreferencedEvidenceArtifact(
		ctx, root, orphan.StorageKey,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatal("unreferenced artifact was not removed")
	}
}

func TestSecretRedactionAcrossStoredFields(t *testing.T) {
	fx := newEvidenceFixture(t)
	ctx := context.Background()

	invocationID, err := fx.store.StartToolInvocation(ctx, StartToolInvocationInput{
		ActorID:        "worker-1",
		EngagementID:   fx.engagementID,
		TaskID:         fx.taskID,
		Adapter:        "http",
		ToolName:       "regression-check",
		ToolVersion:    "1.0",
		ActionClass:    "http_get",
		Target:         "https://user:pass@task-lab.example/path?token=target-token&safe=visible",
		PolicyDecision: "allow",
		ArgumentsJSON: json.RawMessage(`{
			"headers":{"Authorization":"Bearer header-token","X-Api-Key":"api-secret"},
			"argv":["curl","--password","argv-secret",
			        "https://u:p@host.test/?access_token=query-secret&ok=1"],
			"command":"curl --password command-secret --token command-token https://safe.example",
			"nested":[{"client_secret":"nested-secret"}],
			"safe":"visible"
		}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	exitCode := 0
	if err := fx.store.FinishToolInvocation(ctx, FinishToolInvocationInput{
		ActorID:         "worker-1",
		EngagementID:    fx.engagementID,
		InvocationID:    invocationID,
		ExecutionStatus: "succeeded",
		ExitCode:        &exitCode,
		ResultSummary:   "Authorization: Bearer result-token password=result-pass",
		ErrorSummary:    "api_key=error-key&safe=visible",
	}); err != nil {
		t.Fatal(err)
	}

	invocation, err := fx.store.GetToolInvocation(ctx, fx.engagementID, invocationID)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, "tool target", invocation.Target,
		"user", "pass", "target-token")
	assertNoSecrets(t, "tool arguments", string(invocation.ArgumentsJSON),
		"header-token", "api-secret", "argv-secret", "query-secret",
		"command-secret", "command-token", "nested-secret", "u:p")
	assertNoSecrets(t, "tool result", invocation.ResultSummary,
		"result-token", "result-pass")
	assertNoSecrets(t, "tool error", invocation.ErrorSummary,
		"error-key", "api_key=error-key")
	if !strings.Contains(invocation.Target, "visible") ||
		!strings.Contains(string(invocation.ArgumentsJSON), "visible") ||
		!strings.Contains(invocation.ErrorSummary, "visible") {
		t.Fatal("safe values were removed by redaction")
	}

	invocations, err := fx.store.ListToolInvocations(
		ctx, fx.engagementID, ToolInvocationFilter{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(invocations) != 1 {
		t.Fatalf("tool invocations = %d, want 1", len(invocations))
	}
	assertNoSecrets(t, "listed tool arguments", string(invocations[0].ArgumentsJSON),
		"header-token", "api-secret", "argv-secret", "query-secret", "nested-secret")

	metadataRoot := t.TempDir()
	_, metadataSource := writeArtifact(t, []byte("evidence metadata"))
	artifact, err := StoreEvidenceArtifact(metadataRoot, metadataSource)
	if err != nil {
		t.Fatal(err)
	}
	metadataEvidenceID, err := fx.store.CreateEvidence(ctx, CreateEvidenceInput{
		ActorID:      "test-operator",
		EngagementID: fx.engagementID,
		TaskID:       fx.taskID,
		FindingIDs:   []string{fx.findingID},
		StorageKey:   artifact.StorageKey,
		SHA256:       artifact.SHA256,
		SizeBytes:    artifact.SizeBytes,
		MediaType:    "text/plain",
		EvidenceType: "note",
		CollectedAt:  time.Now().UTC(),
		MetadataJSON: json.RawMessage(`{
			"token":"evidence-token",
			"headers":{"X-API-KEY":"evidence-key"},
			"safe":"visible"
		}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := fx.store.GetEvidence(ctx, fx.engagementID, metadataEvidenceID)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, "evidence metadata", string(evidence.MetadataJSON),
		"evidence-token", "evidence-key")
	if !strings.Contains(string(evidence.MetadataJSON), "visible") {
		t.Fatal("safe evidence metadata was removed by redaction")
	}

	if _, err := fx.store.db.ExecContext(ctx, `
		INSERT INTO tool_invocations (
			id, task_id, tool_name, action_class, target, policy_decision,
			started_at, finished_at, result_summary, adapter, execution_status,
			arguments_json, error_summary
		) VALUES (
			'legacy-secret-tool', ?, 'legacy', 'http_get',
			'https://raw:credential@host.test/?token=raw-query',
			'allow', ?, ?, 'Authorization: Bearer raw-result',
			'http', 'succeeded', '{"password":"raw-argument"}',
			'api_key=raw-error'
		)
	`, fx.taskID, timestamp(time.Now().UTC()), timestamp(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	rawInvocation, err := fx.store.GetToolInvocation(
		ctx, fx.engagementID, "legacy-secret-tool",
	)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, "legacy tool target", rawInvocation.Target,
		"raw", "credential", "raw-query")
	assertNoSecrets(t, "legacy tool arguments", string(rawInvocation.ArgumentsJSON),
		"raw-argument")
	assertNoSecrets(t, "legacy tool result", rawInvocation.ResultSummary, "raw-result")
	assertNoSecrets(t, "legacy tool error", rawInvocation.ErrorSummary, "raw-error")

	if _, err := fx.store.db.ExecContext(ctx, `
		INSERT INTO evidence_objects (
			id, task_id, storage_key, sha256, size_bytes, media_type,
			evidence_type, collected_at, metadata_json
		) VALUES (
			'legacy-secret-evidence', ?, 'objects/raw-secret',
			?, 0, 'text/plain', 'note', ?,
			'{"token":"raw-evidence-token","safe":"visible"}'
		)
	`, fx.taskID, strings.Repeat("d", 64), timestamp(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	rawEvidence, err := fx.store.GetEvidence(ctx, fx.engagementID, "legacy-secret-evidence")
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, "legacy evidence metadata", string(rawEvidence.MetadataJSON),
		"raw-evidence-token")
}

func assertNoSecrets(t *testing.T, label, value string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(value, secret) {
			t.Fatalf("%s leaked %q: %s", label, secret, value)
		}
	}
}

func TestDatabaseInvariantsForEvidenceAndToolOutcomes(t *testing.T) {
	fx := newEvidenceFixture(t)
	ctx := context.Background()

	if _, err := fx.store.db.ExecContext(ctx,
		"UPDATE evidence_objects SET approval_status = 'approved' WHERE id = ?",
		fx.evidenceID,
	); err == nil {
		t.Fatal("approval succeeded without approval metadata")
	}
	if err := fx.store.ApproveEvidence(
		ctx, "reviewer", fx.engagementID, fx.evidenceID, "reviewed", fx.root,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.store.db.ExecContext(ctx,
		"UPDATE evidence_objects SET approved_by = 'tampered' WHERE id = ?",
		fx.evidenceID,
	); err == nil {
		t.Fatal("approved evidence metadata update was allowed")
	}
	if _, err := fx.store.db.ExecContext(ctx,
		"UPDATE evidence_objects SET approval_status = 'pending' WHERE id = ?",
		fx.evidenceID,
	); err == nil {
		t.Fatal("evidence approval regression was allowed")
	}

	secondFindingID, err := fx.store.CreateFinding(ctx, CreateFindingInput{
		ActorID:            "test-operator",
		EngagementID:       fx.engagementID,
		TaskID:             fx.taskID,
		AssetID:            fx.assetID,
		Title:              "Unsupported validation",
		VulnerabilityClass: "test",
		Severity:           "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.store.db.ExecContext(ctx,
		"UPDATE findings SET validation_state = 'validated' WHERE id = ?",
		secondFindingID,
	); err == nil {
		t.Fatal("finding was validated without approved evidence")
	}

	observationID, err := fx.store.CreateObservation(ctx, CreateObservationInput{
		ActorID:         "test-operator",
		EngagementID:    fx.engagementID,
		TaskID:          fx.taskID,
		AssetID:         fx.assetID,
		Source:          "manual",
		ObservationType: "note",
		Value:           "immutable observation",
		Confidence:      0.5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.store.db.ExecContext(ctx,
		"UPDATE observations SET value = 'tampered' WHERE id = ?", observationID,
	); err == nil {
		t.Fatal("observation update was allowed")
	}
	if _, err := fx.store.db.ExecContext(ctx,
		"DELETE FROM observations WHERE id = ?", observationID,
	); err == nil {
		t.Fatal("observation delete was allowed")
	}

	hypothesisID, err := fx.store.CreateHypothesis(ctx, CreateHypothesisInput{
		ActorID:            "test-operator",
		EngagementID:       fx.engagementID,
		TaskID:             fx.taskID,
		AssetID:            fx.assetID,
		Title:              "Immutable link",
		VulnerabilityClass: "test",
		ObservationIDs:     []string{observationID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.store.db.ExecContext(ctx, `
		UPDATE hypothesis_observations SET relationship = 'contradicts'
		WHERE hypothesis_id = ? AND observation_id = ?
	`, hypothesisID, observationID); err == nil {
		t.Fatal("hypothesis observation update was allowed")
	}
	if _, err := fx.store.db.ExecContext(ctx, `
		DELETE FROM hypothesis_observations
		WHERE hypothesis_id = ? AND observation_id = ?
	`, hypothesisID, observationID); err == nil {
		t.Fatal("hypothesis observation delete was allowed")
	}

	invocationID, err := fx.store.StartToolInvocation(ctx, StartToolInvocationInput{
		ActorID:        "worker-1",
		EngagementID:   fx.engagementID,
		TaskID:         fx.taskID,
		Adapter:        "http",
		ToolName:       "regression-check",
		ActionClass:    "http_get",
		PolicyDecision: "allow",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.store.FinishToolInvocation(ctx, FinishToolInvocationInput{
		ActorID:         "worker-1",
		EngagementID:    fx.engagementID,
		InvocationID:    invocationID,
		ExecutionStatus: "succeeded",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.store.db.ExecContext(ctx,
		"UPDATE tool_invocations SET execution_status = 'failed' WHERE id = ?",
		invocationID,
	); err == nil {
		t.Fatal("terminal tool outcome update was allowed")
	}
	if _, err := fx.store.db.ExecContext(ctx,
		"UPDATE tool_invocations SET result_summary = 'tampered' WHERE id = ?",
		invocationID,
	); err == nil {
		t.Fatal("terminal tool result update was allowed")
	}
}

func TestRetestResultStatusConsistency(t *testing.T) {
	fx := newEvidenceFixture(t)
	ctx := context.Background()

	cases := []struct {
		name    string
		result  string
		status  FindingStatus
		wantErr bool
	}{
		{name: "pending to fixed", result: "pending", status: FindingFixed, wantErr: true},
		{name: "pending to candidate", result: "pending", status: FindingCandidate, wantErr: true},
		{name: "inconclusive to fixed", result: "inconclusive", status: FindingFixed, wantErr: true},
		{name: "reproduced to fixed", result: "reproduced", status: FindingFixed, wantErr: true},
		{name: "not reproduced to retest", result: "not_reproduced", status: FindingRetestRequired, wantErr: true},
		{name: "pending to retest", result: "pending", status: FindingRetestRequired},
		{name: "not reproduced to fixed", result: "not_reproduced", status: FindingFixed},
		{name: "not reproduced to candidate", result: "not_reproduced", status: FindingCandidate},
	}

	valid := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			_, err := fx.store.RecordRetest(ctx, RecordRetestInput{
				ActorID:            "test-operator",
				EngagementID:       fx.engagementID,
				FindingID:          fx.findingID,
				TaskID:             fx.taskID,
				Result:             tc.result,
				TestedBy:           "retester",
				FindingStatusAfter: &status,
			})
			if tc.wantErr && err == nil {
				t.Fatal("inconsistent retest result/status was accepted")
			}
			if !tc.wantErr {
				if err != nil {
					t.Fatal(err)
				}
				valid++
			}
		})
	}
	retests, err := fx.store.ListRetests(ctx, fx.engagementID, RetestFilter{
		FindingID: fx.findingID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(retests) != valid {
		t.Fatalf("retests = %d, want %d", len(retests), valid)
	}
}

func TestHypothesisObservationAssetCompatibility(t *testing.T) {
	s, engagementID, authorizationID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	secondScopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "second-asset.example",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "test-approver", secondScopeID); err != nil {
		t.Fatal(err)
	}
	taskID, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authorizationID,
		Title:           "Two asset task",
		Phase:           "validation",
		Priority:        60,
		ScopeAssetIDs:   []string{scopeID, secondScopeID},
	})
	if err != nil {
		t.Fatal(err)
	}
	assetID := scopeAssetID(t, s, scopeID)
	secondAssetID := scopeAssetID(t, s, secondScopeID)

	otherObservationID, err := s.CreateObservation(ctx, CreateObservationInput{
		ActorID:         "test-operator",
		EngagementID:    engagementID,
		TaskID:          taskID,
		AssetID:         secondAssetID,
		Source:          "manual",
		ObservationType: "note",
		Value:           "observation on another asset",
		Confidence:      0.5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateHypothesis(ctx, CreateHypothesisInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		TaskID:             taskID,
		AssetID:            assetID,
		Title:              "Mismatched hypothesis",
		VulnerabilityClass: "test",
		ObservationIDs:     []string{otherObservationID},
	}); err == nil {
		t.Fatal("hypothesis accepted an observation from another asset")
	}

	hypothesisID, err := s.CreateHypothesis(ctx, CreateHypothesisInput{
		ActorID:            "test-operator",
		EngagementID:       engagementID,
		TaskID:             taskID,
		AssetID:            assetID,
		Title:              "Asset-bound hypothesis",
		VulnerabilityClass: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LinkHypothesisObservation(
		ctx, "test-operator", engagementID, hypothesisID,
		otherObservationID, "supports",
	); err == nil {
		t.Fatal("hypothesis link accepted an observation from another asset")
	}

	taskWideObservationID, err := s.CreateObservation(ctx, CreateObservationInput{
		ActorID:         "test-operator",
		EngagementID:    engagementID,
		TaskID:          taskID,
		Source:          "manual",
		ObservationType: "note",
		Value:           "task-wide observation",
		Confidence:      0.5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LinkHypothesisObservation(
		ctx, "test-operator", engagementID, hypothesisID,
		taskWideObservationID, "supports",
	); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationV7CorrectsLegacyRowsAndPreservesObservationLinks(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-v6.db")

	legacyDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	files := []string{
		"schema.sql",
		"migrations/002_execution_control.sql",
		"migrations/003_request_reservations.sql",
		"migrations/004_request_budgets.sql",
		"migrations/005_asset_intelligence.sql",
		"migrations/006_evidence_foundation.sql",
	}
	for _, file := range files {
		content, err := schemaFS.ReadFile(file)
		if err != nil {
			legacyDB.Close()
			t.Fatal(err)
		}
		if _, err := legacyDB.ExecContext(ctx, string(content)); err != nil {
			legacyDB.Close()
			t.Fatal(err)
		}
	}
	if _, err := legacyDB.ExecContext(ctx, "PRAGMA user_version = 6"); err != nil {
		legacyDB.Close()
		t.Fatal(err)
	}
	nowValue := "2026-01-01T00:00:00Z"
	if _, err := legacyDB.ExecContext(ctx, `
		INSERT INTO engagements (id, name, created_at, updated_at)
		VALUES ('legacy-engagement', 'Legacy', ?, ?);
		INSERT INTO authorizations (
			id, engagement_id, document_ref, document_sha256, signed_by,
			starts_at, expires_at, created_at
		) VALUES (
			'legacy-auth', 'legacy-engagement', 'authorization.pdf',
			'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
			'Legacy Owner', ?, '2027-01-01T00:00:00Z', ?
		);
		INSERT INTO tasks (
			id, engagement_id, authorization_id, title, phase, created_at, updated_at
		) VALUES ('legacy-task', 'legacy-engagement', 'legacy-auth',
		          'Legacy task', 'validation', ?, ?);
		INSERT INTO findings (
			id, task_id, title, description, vulnerability_class, severity,
			status, validation_state, created_at, updated_at
		) VALUES ('legacy-finding', 'legacy-task', 'Legacy finding', '', 'test',
		          'low', 'candidate', 'validated', ?, ?);
		INSERT INTO evidence_objects (
			id, task_id, storage_key, sha256, size_bytes, media_type,
			evidence_type, collected_at, metadata_json, approval_status,
			approved_by, approved_at, approval_reason
		) VALUES (
			'legacy-evidence', 'legacy-task', 'objects/legacy',
			'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
			0, 'text/plain', 'note', ?, '{}', 'approved', 'legacy', NULL, ''
		);
		INSERT INTO finding_evidence (finding_id, evidence_id)
		VALUES ('legacy-finding', 'legacy-evidence');
		INSERT INTO evidence_objects (
			id, task_id, storage_key, sha256, size_bytes, media_type,
			evidence_type, collected_at, metadata_json, approval_status,
			approved_by, approved_at, approval_reason
		) VALUES (
			'valid-evidence', 'legacy-task', 'objects/valid',
			'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
			0, 'text/plain', 'note', ?, '{}', 'approved', 'reviewer', ?, 'reviewed'
		);
		INSERT INTO tool_invocations (
			id, task_id, tool_name, action_class, policy_decision, started_at,
			finished_at, adapter, execution_status, arguments_json, error_summary
		) VALUES (
			'legacy-tool', 'legacy-task', 'legacy', 'http_get', 'allow', ?, ?,
			'http', 'started', '{}', ''
		);
		INSERT INTO observations (
			id, task_id, source, observation_type, value, confidence,
			observed_at, tool_invocation_id
		) VALUES (
			'legacy-observation', 'legacy-task', 'http', 'response',
			'legacy', 0.5, ?, 'legacy-tool'
		);
	`, nowValue, nowValue, nowValue, nowValue, nowValue, nowValue,
		nowValue, nowValue, nowValue, nowValue, nowValue, nowValue,
		nowValue, nowValue); err != nil {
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

	var approvalStatus string
	var approvedBy, approvedAt sql.NullString
	var approvalReason string
	if err := s.db.QueryRowContext(ctx, `
		SELECT approval_status, approved_by, approved_at, approval_reason
		FROM evidence_objects WHERE id = 'legacy-evidence'
	`).Scan(&approvalStatus, &approvedBy, &approvedAt, &approvalReason); err != nil {
		t.Fatal(err)
	}
	if approvalStatus != "pending" || approvedBy.Valid || approvedAt.Valid ||
		approvalReason != "" {
		t.Fatalf(
			"legacy approval was not corrected: %s %#v %#v %q",
			approvalStatus, approvedBy, approvedAt, approvalReason,
		)
	}

	var validationState string
	if err := s.db.QueryRowContext(ctx, `
		SELECT validation_state FROM findings WHERE id = 'legacy-finding'
	`).Scan(&validationState); err != nil {
		t.Fatal(err)
	}
	if validationState != "suspected" {
		t.Fatalf("legacy validation state = %q, want suspected", validationState)
	}
	var validApprovalStatus string
	if err := s.db.QueryRowContext(ctx, `
		SELECT approval_status FROM evidence_objects WHERE id = 'valid-evidence'
	`).Scan(&validApprovalStatus); err != nil {
		t.Fatal(err)
	}
	if validApprovalStatus != "approved" {
		t.Fatalf("valid approval status = %q, want approved", validApprovalStatus)
	}

	var executionStatus, finishedAt string
	var observationToolID sql.NullString
	if err := s.db.QueryRowContext(ctx, `
		SELECT execution_status, finished_at FROM tool_invocations
		WHERE id = 'legacy-tool'
	`).Scan(&executionStatus, &finishedAt); err != nil {
		t.Fatal(err)
	}
	if executionStatus != "unknown" || finishedAt == "" {
		t.Fatalf("legacy tool state = %q, finished_at = %q", executionStatus, finishedAt)
	}
	if err := s.db.QueryRowContext(ctx, `
		SELECT tool_invocation_id FROM observations
		WHERE id = 'legacy-observation'
	`).Scan(&observationToolID); err != nil {
		t.Fatal(err)
	}
	if !observationToolID.Valid || observationToolID.String != "legacy-tool" {
		t.Fatalf("observation link changed: %#v", observationToolID)
	}
	rows, err := s.db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("migration introduced a foreign key violation")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var foreignKeys int
	if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatal(err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign keys = %d, want 1 after migration", foreignKeys)
	}
}
