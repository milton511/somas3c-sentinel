package adapters

import (
	"context"
	"testing"
)

func TestNmapName(t *testing.T) {
	a := &NmapAdapter{}
	if got := a.Name(); got != "nmap" {
		t.Fatalf("Name() = %q, want %q", got, "nmap")
	}
}

func TestNmapRejectsScript(t *testing.T) {
	a := &NmapAdapter{}
	if err := a.ValidateArgs(context.Background(), "eng-1", []string{"--script=vuln"}); err == nil {
		t.Fatal("ValidateArgs() = nil, want error for --script argument")
	}
}
