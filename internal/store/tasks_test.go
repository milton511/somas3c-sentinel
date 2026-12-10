package store

import (
	"context"
	"strings"
	"testing"
)

func setupActiveTaskEnvironment(t *testing.T) (
	*Store,
	string,
	string,
	string,
) {
	t.Helper()

	s := openTestStore(t)
	ctx := context.Background()

	engagementID, authID := setupAuthorizedEngagement(t, s)

	scopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "task-lab.example",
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

	return s, engagementID, authID, scopeID
}

func TestTaskCreateQueueAndRead(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Passive reconnaissance baseline",
		Phase:           "recon",
		Priority:        70,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatal(err)
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}

	if task.Status != "draft" {
		t.Fatalf("initial task status = %q, want draft", task.Status)
	}
	if task.Phase != "recon" {
		t.Fatalf("task phase = %q, want recon", task.Phase)
	}
	if task.Priority != 70 {
		t.Fatalf("task priority = %d, want 70", task.Priority)
	}
	if len(task.ScopeAssetIDs) != 1 || task.ScopeAssetIDs[0] != scopeID {
		t.Fatalf("unexpected task scope assignments: %#v", task.ScopeAssetIDs)
	}

	if err := s.QueueTask(ctx, "test-operator", taskID); err != nil {
		t.Fatal(err)
	}

	task, err = s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "queued" {
		t.Fatalf("queued task status = %q, want queued", task.Status)
	}

	if err := s.QueueTask(ctx, "test-operator", taskID); err == nil {
		t.Fatal("task was queued more than once")
	}

	count, err := s.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if count != 8 {
		t.Fatalf("audit event count = %d, want 8", count)
	}
}

func TestCreateTaskRejectsPostExploitation(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	_, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Disabled phase test",
		Phase:           "post_exploitation",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err == nil {
		t.Fatal("post_exploitation task creation unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCreateTaskRequiresApprovedScope(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	engagementID, authID := setupAuthorizedEngagement(t, s)

	scopeID, err := s.AddScopeAsset(ctx, "test-operator", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "pending-task-lab.example",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ActivateEngagement(ctx, "test-approver", engagementID); err == nil {
		t.Fatal("engagement activated without an approved scope asset")
	}

	// Approve the scope and activate the engagement, then revoke it before
	// creating a task. Task creation must reject the revoked asset.
	if err := s.ApproveScopeAsset(ctx, "test-approver", scopeID); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateEngagement(ctx, "test-approver", engagementID); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeScopeAsset(
		ctx, "test-operator", scopeID, "test revocation",
	); err != nil {
		t.Fatal(err)
	}

	_, err = s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Revoked scope test",
		Phase:           "recon",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err == nil {
		t.Fatal("task creation accepted a revoked scope asset")
	}
}

func TestQueueTaskRevalidatesAuthorization(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Authorization revalidation test",
		Phase:           "recon",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.RevokeAuthorization(
		ctx, "test-operator", authID, "test revocation",
	); err != nil {
		t.Fatal(err)
	}

	if err := s.QueueTask(ctx, "test-operator", taskID); err == nil {
		t.Fatal("task was queued after its authorization was revoked")
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "draft" {
		t.Fatalf("task status = %q, want draft after rejected queue", task.Status)
	}
}

func TestQueueTaskRevalidatesScope(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Scope revalidation test",
		Phase:           "recon",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.RevokeScopeAsset(
		ctx, "test-operator", scopeID, "test revocation",
	); err != nil {
		t.Fatal(err)
	}

	if err := s.QueueTask(ctx, "test-operator", taskID); err == nil {
		t.Fatal("task was queued after its scope asset was revoked")
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "draft" {
		t.Fatalf("task status = %q, want draft after rejected queue", task.Status)
	}
}

func TestCreateTaskRejectsDuplicateScopeIDs(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	_, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Duplicate scope test",
		Phase:           "recon",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID, scopeID},
	})
	if err == nil {
		t.Fatal("duplicate scope asset IDs were accepted")
	}
}

func TestCreateTaskRejectsInvalidPriority(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	_, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Invalid priority test",
		Phase:           "recon",
		Priority:        101,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err == nil {
		t.Fatal("out-of-range task priority was accepted")
	}
}

func TestCancelTaskBeforeExecution(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	newTask := func(title string) string {
		t.Helper()
		id, err := s.CreateTask(ctx, "test-operator", TaskInput{
			EngagementID:    engagementID,
			AuthorizationID: authID,
			Title:           title,
			Phase:           "recon",
			Priority:        50,
			ScopeAssetIDs:   []string{scopeID},
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	draftID := newTask("Cancel draft task")
	if err := s.CancelTask(ctx, "test-operator", draftID, "superseded"); err != nil {
		t.Fatal(err)
	}

	draft, err := s.GetTask(ctx, draftID)
	if err != nil {
		t.Fatal(err)
	}
	if draft.Status != "cancelled" {
		t.Fatalf("draft cancellation status = %q, want cancelled", draft.Status)
	}

	queuedID := newTask("Cancel queued task")
	if err := s.QueueTask(ctx, "test-operator", queuedID); err != nil {
		t.Fatal(err)
	}
	if err := s.CancelTask(ctx, "test-operator", queuedID, "operator stopped queue"); err != nil {
		t.Fatal(err)
	}

	queued, err := s.GetTask(ctx, queuedID)
	if err != nil {
		t.Fatal(err)
	}
	if queued.Status != "cancelled" {
		t.Fatalf("queued cancellation status = %q, want cancelled", queued.Status)
	}

	if err := s.CancelTask(ctx, "test-operator", queuedID, "duplicate cancellation"); err == nil {
		t.Fatal("already-cancelled task was cancelled again")
	}

	count, err := s.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if count != 11 {
		t.Fatalf("audit event count = %d, want 11", count)
	}
}

func TestCancelTaskRejectsRunningTask(t *testing.T) {
	s, engagementID, authID, scopeID := setupActiveTaskEnvironment(t)
	ctx := context.Background()

	taskID, err := s.CreateTask(ctx, "test-operator", TaskInput{
		EngagementID:    engagementID,
		AuthorizationID: authID,
		Title:           "Running task cancellation boundary",
		Phase:           "recon",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a running state to test the public cancellation boundary.
	if _, err := s.db.ExecContext(ctx,
		"UPDATE tasks SET status = 'running' WHERE id = ?", taskID,
	); err != nil {
		t.Fatal(err)
	}

	if err := s.CancelTask(ctx, "test-operator", taskID, "test cancellation"); err == nil {
		t.Fatal("running task was cancelled without worker handshake")
	}

	task, err := s.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "running" {
		t.Fatalf("running task status = %q, want running", task.Status)
	}
}
