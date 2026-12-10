package adapters

import (
	"context"
	"testing"
)

func TestSqlmapName(t *testing.T) {
	a := &SqlmapAdapter{}
	if got := a.Name(); got != "sqlmap" {
		t.Fatalf("Name() = %q, want %q", got, "sqlmap")
	}
}

func TestSqlmapRejectsOSShell(t *testing.T) {
	a := &SqlmapAdapter{}
	for _, arg := range []string{"--os-shell", "--os-pwn", "--file-write", "../../etc/passwd"} {
		if err := a.ValidateArgs(context.Background(), "eng-1", []string{arg}); err == nil {
			t.Fatalf("ValidateArgs() = nil, want error for %q", arg)
		}
	}
}
