package adapters

import (
	"testing"

	"somas3c-sentinel/internal/store"
)

func TestNucleiParseFindings(t *testing.T) {
	canned := `{"info":{"name":"SQL Injection","severity":"critical","description":"SQLi in /login","classification":{"cwe":"CWE-89"}}}
{"info":{"name":"XSS","severity":"high","description":"Reflected XSS in /search","classification":{"cwe":"CWE-79"}}}
`
	a := &NucleiAdapter{}
	result := Result{Stdout: []byte(canned)}

	findings, err := a.ParseFindings("eng-1", "task-1", result)
	if err != nil {
		t.Fatalf("ParseFindings() returned error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("ParseFindings() returned %d findings, want 2", len(findings))
	}

	want := []store.FindingInput{
		{
			EngagementID: "eng-1",
			TaskID:       "task-1",
			Title:        "SQL Injection",
			Description:  "SQLi in /login",
			Severity:     "critical",
			CWE:          "CWE-89",
		},
		{
			EngagementID: "eng-1",
			TaskID:       "task-1",
			Title:        "XSS",
			Description:  "Reflected XSS in /search",
			Severity:     "high",
			CWE:          "CWE-79",
		},
	}
	for i, w := range want {
		if findings[i] != w {
			t.Errorf("findings[%d] = %+v, want %+v", i, findings[i], w)
		}
	}
}

func TestNucleiParseFindingsSkipsNonJSON(t *testing.T) {
	canned := `[INF] No results found
{"info":{"name":"SQL Injection","severity":"critical","description":"SQLi in /login","classification":{"cwe":"CWE-89"}}}
{"info":{"name":"XSS","severity":"high","description":"Reflected XSS in /search","classification":{"cwe":"CWE-79"}}}
`
	a := &NucleiAdapter{}
	result := Result{Stdout: []byte(canned)}

	findings, err := a.ParseFindings("eng-1", "task-1", result)
	if err != nil {
		t.Fatalf("ParseFindings() returned error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("ParseFindings() returned %d findings, want 2", len(findings))
	}
}
