package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelpDoesNotOpenDatabase(t *testing.T) {
	for _, argument := range []string{"--help", "-h", "help"} {
		t.Run(argument, func(t *testing.T) {
			dir := t.TempDir()
			originalDir, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chdir(dir); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Chdir(originalDir); err != nil {
					t.Errorf("restore working directory: %v", err)
				}
			})

			var stdout, stderr bytes.Buffer
			code := run([]string{argument}, &stdout, &stderr)

			if code != 0 {
				t.Fatalf("exit code = %d, want 0; stderr: %s", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "Usage: sentinel-db") {
				t.Fatalf("help output missing usage: %s", stdout.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("unexpected stderr: %s", stderr.String())
			}
			if _, err := os.Stat(filepath.Join(dir, "data", "sentinel.db")); !os.IsNotExist(err) {
				t.Fatalf("help unexpectedly created default database; stat error: %v", err)
			}
		})
	}
}

func TestRejectsInvalidArguments(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown long option", args: []string{"--unknown"}},
		{name: "unknown short option", args: []string{"-x"}},
		{name: "too many paths", args: []string{"one.db", "two.db"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(test.args, &stdout, &stderr)

			if code != 2 {
				t.Fatalf("exit code = %d, want 2; stderr: %s", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "Usage: sentinel-db") {
				t.Fatalf("stderr missing usage: %s", stderr.String())
			}
		})
	}
}

func TestReportsActualSchemaVersionAndSQLiteHealth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel-test.db")

	var stdout, stderr bytes.Buffer
	code := run([]string{path}, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr: %s", code, stderr.String())
	}

	output := stdout.String()
	if !strings.Contains(output, "Schema version: 7") {
		t.Fatalf("output missing actual schema version: %s", output)
	}
	if !strings.Contains(output, "SQLite health: OK") {
		t.Fatalf("output missing SQLite health: %s", output)
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("database was not created: %v", err)
	}
}
