package runner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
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
