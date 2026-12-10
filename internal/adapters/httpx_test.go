package adapters

import (
	"context"
	"testing"
)

func TestHttpxName(t *testing.T) {
	a := &HttpxAdapter{}
	if got := a.Name(); got != "httpx" {
		t.Fatalf("Name() = %q, want %q", got, "httpx")
	}
}

func TestHttpxRejectsOutput(t *testing.T) {
	a := &HttpxAdapter{}
	if err := a.ValidateArgs(context.Background(), "eng-1", []string{"--output-json=results.json"}); err == nil {
		t.Fatal("ValidateArgs() = nil, want error for --output argument")
	}
}
