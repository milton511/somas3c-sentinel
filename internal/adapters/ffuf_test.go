package adapters

import (
	"context"
	"testing"
)

func TestFfufName(t *testing.T) {
	a := &FfufAdapter{}
	if got := a.Name(); got != "ffuf" {
		t.Fatalf("Name() = %q, want %q", got, "ffuf")
	}
}

func TestFfufRejectsOutput(t *testing.T) {
	a := &FfufAdapter{}
	for _, arg := range []string{"--output-json=results.json", "-o results.json", "../../etc/passwd"} {
		if err := a.ValidateArgs(context.Background(), "eng-1", []string{arg}); err == nil {
			t.Fatalf("ValidateArgs() = nil, want error for %q", arg)
		}
	}
}
