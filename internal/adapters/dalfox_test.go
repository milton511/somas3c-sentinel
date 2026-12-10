package adapters

import (
	"context"
	"testing"
)

func TestDalfoxName(t *testing.T) {
	a := &DalfoxAdapter{}
	if got := a.Name(); got != "dalfox" {
		t.Fatalf("Name() = %q, want %q", got, "dalfox")
	}
}

func TestDalfoxRejectsBlind(t *testing.T) {
	a := &DalfoxAdapter{}
	for _, arg := range []string{"--blind", "--output", "../../etc/passwd"} {
		if err := a.ValidateArgs(context.Background(), "eng-1", []string{arg}); err == nil {
			t.Fatalf("ValidateArgs() = nil, want error for %q", arg)
		}
	}
}
