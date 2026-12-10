package adapters

import (
	"context"
	"testing"
)

func TestNucleiName(t *testing.T) {
	a := &NucleiAdapter{}
	if got := a.Name(); got != "nuclei" {
		t.Fatalf("Name() = %q, want %q", got, "nuclei")
	}
}

func TestNucleiRejectsExec(t *testing.T) {
	a := &NucleiAdapter{}
	for _, arg := range []string{"--exec", "-o results.json", "../../etc/passwd"} {
		if err := a.ValidateArgs(context.Background(), "eng-1", []string{arg}); err == nil {
			t.Fatalf("ValidateArgs() = nil, want error for %q", arg)
		}
	}
}

func TestNucleiNoFindingsIsSuccess(t *testing.T) {
	a := &NucleiAdapter{}
	result := Result{
		Stdout:   []byte(""),
		Stderr:   []byte(""),
		ExitCode: 1,
	}
	findings, err := a.ParseFindings("eng-1", "task-1", result)
	if err != nil {
		t.Fatalf("ParseFindings() error = %v, want nil", err)
	}
	if len(findings) != 0 {
		t.Fatalf("ParseFindings() = %d findings, want 0", len(findings))
	}
}
