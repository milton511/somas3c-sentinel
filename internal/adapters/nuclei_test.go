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
