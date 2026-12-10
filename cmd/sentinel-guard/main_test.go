package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestMainCompiles(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sentinel-guard")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	cmd := exec.Command(bin, "--help")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sentinel-guard --help failed: %v\n%s", err, out)
	}
}
