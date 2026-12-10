package planner

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAIPlanParsesIntents(t *testing.T) {
	const wantContent = `[{"description":"retest the open port","tool":"nmap","target":"10.0.0.5","priority":1},{"description":"run nuclei template","tool":"nuclei","priority":2}]`
	const findingsJSON = `[{"id":"f1","title":"open port"}]`

	var gotAuth string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotBody, _ = io.ReadAll(r.Body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": wantContent}},
			},
		})
	}))
	defer srv.Close()

	p := &AIPlanner{
		Endpoint: srv.URL,
		Model:    "test-model",
		Signer:   testSigner{header: "Bearer test-token"},
	}

	intents, err := p.Plan(context.Background(), []byte(findingsJSON))
	if err != nil {
		t.Fatalf("Plan() error: %v", err)
	}
	if len(intents) != 2 {
		t.Fatalf("len(intents) = %d, want 2", len(intents))
	}
	if intents[0].Description != "retest the open port" {
		t.Errorf("intents[0].Description = %q", intents[0].Description)
	}
	if intents[0].Tool != "nmap" || intents[0].Target != "10.0.0.5" || intents[0].Priority != 1 {
		t.Errorf("intents[0] = %+v", intents[0])
	}
	if intents[1].Tool != "nuclei" || intents[1].Priority != 2 {
		t.Errorf("intents[1] = %+v", intents[1])
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization header = %q, want %q", gotAuth, "Bearer test-token")
	}
	if gotBody == nil {
		t.Fatal("server did not receive a request body")
	}
	var sent struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(gotBody, &sent); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	if sent.Model != "test-model" {
		t.Errorf("request model = %q, want %q", sent.Model, "test-model")
	}
	foundFindings := false
	for _, m := range sent.Messages {
		if m.Role == "user" && m.Content == findingsJSON {
			foundFindings = true
		}
	}
	if !foundFindings {
		t.Errorf("request messages do not contain the findings JSON as the user content: %s", gotBody)
	}
}

func TestAIPlanRequiresSigner(t *testing.T) {
	p := &AIPlanner{Endpoint: "http://127.0.0.1:1"}
	if _, err := p.Plan(context.Background(), []byte(`[]`)); err == nil {
		t.Fatal("Plan() = nil error, want error when signer is missing")
	}
}

type testSigner struct {
	header string
}

func (s testSigner) Sign(req *http.Request, _ []byte) error {
	req.Header.Set("Authorization", s.header)
	return nil
}
