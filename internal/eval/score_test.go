package eval

import "testing"

func TestScoreFindingAllPass(t *testing.T) {
	gt := GroundTruth{
		Component: "auth",
		Class:     "injection",
		Keywords:  []string{"sql", "union"},
		Proof:     "200 OK",
	}
	f := Finding{
		Component: "auth",
		Class:     "injection",
		Content:   "sql union select detected",
		Proof:     "HTTP 200 OK response",
	}
	got := ScoreFinding(gt, f)
	if !got.Passed {
		t.Fatalf("expected pass, got failed gate %q", got.FailedGate)
	}
	if got.FailedGate != "" {
		t.Fatalf("expected empty failed gate, got %q", got.FailedGate)
	}
}

func TestScoreFindingComponentFail(t *testing.T) {
	gt := GroundTruth{
		Component: "auth",
		Class:     "injection",
		Keywords:  []string{"sql"},
		Proof:     "200 OK",
	}
	f := Finding{
		Component: "billing",
		Class:     "injection",
		Content:   "sql union select detected",
		Proof:     "HTTP 200 OK response",
	}
	got := ScoreFinding(gt, f)
	if got.Passed {
		t.Fatal("expected fail, got pass")
	}
	if got.FailedGate != "component" {
		t.Fatalf("expected failed gate %q, got %q", "component", got.FailedGate)
	}
}

func TestScoreFindingKeywordFail(t *testing.T) {
	gt := GroundTruth{
		Component: "auth",
		Class:     "injection",
		Keywords:  []string{"sql", "union"},
		Proof:     "200 OK",
	}
	f := Finding{
		Component: "auth",
		Class:     "injection",
		Content:   "no relevant keywords here",
		Proof:     "HTTP 200 OK response",
	}
	got := ScoreFinding(gt, f)
	if got.Passed {
		t.Fatal("expected fail, got pass")
	}
	if got.FailedGate != "keyword" {
		t.Fatalf("expected failed gate %q, got %q", "keyword", got.FailedGate)
	}
}

func TestScoreFindingProofFail(t *testing.T) {
	gt := GroundTruth{
		Component: "auth",
		Class:     "injection",
		Keywords:  []string{"sql"},
		Proof:     "200 OK",
	}
	f := Finding{
		Component: "auth",
		Class:     "injection",
		Content:   "sql union select detected",
		Proof:     "no evidence captured",
	}
	got := ScoreFinding(gt, f)
	if got.Passed {
		t.Fatal("expected fail, got pass")
	}
	if got.FailedGate != "proof" {
		t.Fatalf("expected failed gate %q, got %q", "proof", got.FailedGate)
	}
}
