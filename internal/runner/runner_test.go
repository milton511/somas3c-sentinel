package runner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"somas3c-sentinel/internal/adapters"
	"somas3c-sentinel/internal/planner"
	"somas3c-sentinel/internal/store"
)

type fakeAdapter struct {
	calls atomic.Int64
}

func (f *fakeAdapter) Name() string { return "nmap" }

func (f *fakeAdapter) AllowedTechniques() []string { return nil }

func (f *fakeAdapter) ValidateArgs(_ context.Context, _ string, _ []string) error {
	return nil
}

func (f *fakeAdapter) Run(_ context.Context, _, _, _ string, _ []string) (adapters.Result, error) {
	f.calls.Add(1)
	return adapters.Result{
		Stdout:   []byte("canned output"),
		ExitCode: 0,
		Duration: time.Millisecond,
	}, nil
}

func (f *fakeAdapter) ParseFindings(_, _ string, _ adapters.Result) ([]store.FindingInput, error) {
	return []store.FindingInput{}, nil
}

// fakePlanner is an AIPlanner backed by a test HTTP server that returns one
// intent on the first Plan call and zero intents on the second.
func fakePlanner(t *testing.T) (*planner.AIPlanner, *atomic.Int64) {
	t.Helper()

	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		var body string
		if n == 1 {
			body = `[{"id":"task-1","description":"scan host","tool":"nmap","target":"10.0.0.5","priority":1}]`
		} else {
			body = `[]`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}]}`, body)
	}))
	t.Cleanup(server.Close)

	return &planner.AIPlanner{
		Endpoint: server.URL,
		Model:    "test-model",
		Signer:   adapters.NoAuthSigner{},
		Client:   server.Client(),
	}, &calls
}

// fakeAdapterWithTechnique is a fakeAdapter that declares a single allowed
// technique so the runner's technique gate can be exercised.
type fakeAdapterWithTechnique struct {
	fakeAdapter
	technique string
}

func (f *fakeAdapterWithTechnique) AllowedTechniques() []string {
	return []string{f.technique}
}

// fakePlannerWithTechnique returns an AIPlanner whose first Plan call yields a
// single intent carrying the given technique, and whose second call yields none.
func fakePlannerWithTechnique(t *testing.T, technique string) *planner.AIPlanner {
	t.Helper()

	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		var body string
		if n == 1 {
			body = `[{"id":"task-1","description":"scan host","tool":"nmap","target":"10.0.0.5","technique":"` + technique + `","priority":1}]`
		} else {
			body = `[]`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}]}`, body)
	}))
	t.Cleanup(server.Close)

	return &planner.AIPlanner{
		Endpoint: server.URL,
		Model:    "test-model",
		Signer:   adapters.NoAuthSigner{},
		Client:   server.Client(),
	}
}

func TestRunnerRejectsDisallowedTechnique(t *testing.T) {
	adapter := &fakeAdapterWithTechnique{technique: "T1046"}
	plannerClient := fakePlannerWithTechnique(t, "T1190")

	r := &Runner{
		Planner:       plannerClient,
		Adapters:      map[string]adapters.Adapter{"nmap": adapter},
		MaxIterations: 5,
	}

	err := r.Run(context.Background(), "eng-1", []byte(`[]`))
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	if got := adapter.calls.Load(); got != 0 {
		t.Errorf("adapter Run calls = %d, want 0 (technique T1190 not allowed by adapter)", got)
	}
}

func TestRunStopsWhenPlannerHasNoIntents(t *testing.T) {
	plannerClient, plannerCalls := fakePlanner(t)
	adapter := &fakeAdapter{}

	r := &Runner{
		Planner:       plannerClient,
		Adapters:      map[string]adapters.Adapter{"nmap": adapter},
		MaxIterations: 5,
	}

	err := r.Run(context.Background(), "eng-1", []byte(`[]`))
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	if got := plannerCalls.Load(); got != 2 {
		t.Errorf("planner Plan calls = %d, want 2", got)
	}
	if got := adapter.calls.Load(); got != 1 {
		t.Errorf("adapter Run calls = %d, want 1", got)
	}
}

// fakePlannerForTask returns an AIPlanner whose first Plan call yields a single
// intent whose ID is the given taskID, and whose second call yields none.
func fakePlannerForTask(t *testing.T, taskID string) (*planner.AIPlanner, *atomic.Int64) {
	t.Helper()

	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		var body string
		if n == 1 {
			body = `[{"id":"` + taskID + `","description":"scan host","tool":"nmap","target":"10.0.0.5","priority":1}]`
		} else {
			body = `[]`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%q}}]}`, body)
	}))
	t.Cleanup(server.Close)

	return &planner.AIPlanner{
		Endpoint: server.URL,
		Model:    "test-model",
		Signer:   adapters.NoAuthSigner{},
		Client:   server.Client(),
	}, &calls
}

// findingAdapter is a fakeAdapter whose ParseFindings returns a single
// FindingInput so the runner's finding-recording path can be exercised.
type findingAdapter struct {
	fakeAdapter
	finding store.FindingInput
}

func (f *findingAdapter) ParseFindings(engagementID, taskID string, _ adapters.Result) ([]store.FindingInput, error) {
	return []store.FindingInput{{
		EngagementID:       engagementID,
		TaskID:             taskID,
		Title:              f.finding.Title,
		Description:        f.finding.Description,
		VulnerabilityClass: f.finding.VulnerabilityClass,
		Severity:           f.finding.Severity,
		Confidence:         f.finding.Confidence,
		CWE:                f.finding.CWE,
	}}, nil
}

// setupRunnerStore builds a real store with an approved engagement, scope, and
// task so the runner can record findings against it.
func setupRunnerStore(t *testing.T) (*store.Store, string, string) {
	t.Helper()
	ctx := context.Background()

	s, err := store.Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	engagementID, err := s.CreateEngagement(ctx, "test-operator", store.EngagementInput{
		Name:    "runner engagement",
		Purpose: "runner test",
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
		Value:        "runner.example",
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
		Title:           "runner task",
		Phase:           "validation",
		Priority:        50,
		ScopeAssetIDs:   []string{scopeID},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, engagementID, taskID
}

func TestRunnerCreatesFindings(t *testing.T) {
	s, engagementID, taskID := setupRunnerStore(t)

	adapter := &findingAdapter{
		finding: store.FindingInput{
			Title:              "SQL Injection",
			Description:        "SQLi in /login",
			VulnerabilityClass: "injection",
			Severity:           "critical",
			Confidence:         0.9,
			CWE:                "CWE-89",
		},
	}
	plannerClient, plannerCalls := fakePlannerForTask(t, taskID)

	r := &Runner{
		Store:         s,
		Planner:       plannerClient,
		Adapters:      map[string]adapters.Adapter{"nmap": adapter},
		MaxIterations: 5,
	}

	err := r.Run(context.Background(), engagementID, []byte(`[]`))
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	if got := plannerCalls.Load(); got != 2 {
		t.Errorf("planner Plan calls = %d, want 2", got)
	}

	findings, err := s.ListFindings(context.Background(), engagementID, store.FindingFilter{})
	if err != nil {
		t.Fatalf("ListFindings returned error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if findings[0].TaskID != taskID {
		t.Errorf("finding task = %q, want %q", findings[0].TaskID, taskID)
	}
	if findings[0].Title != "SQL Injection" {
		t.Errorf("finding title = %q, want %q", findings[0].Title, "SQL Injection")
	}
}
