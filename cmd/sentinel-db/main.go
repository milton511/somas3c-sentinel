package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"somas3c-sentinel/internal/store"
)

const usage = "Usage: sentinel-db [--help|-h|help] [database-path]"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "--help", "-h", "help":
			fmt.Fprintln(stdout, "SOMAS3C SENTINEL DATABASE")
			fmt.Fprintln(stdout, usage)
			fmt.Fprintln(stdout, "")
			fmt.Fprintln(stdout, "Initializes or checks the Sentinel SQLite database.")
			fmt.Fprintln(stdout, "The default database path is data/sentinel.db.")
			return 0
		}
	}

	if len(args) > 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}

	path := "data/sentinel.db"
	if len(args) == 1 {
		if strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(stderr, "Unknown option: %s\n", args[0])
			fmt.Fprintln(stderr, usage)
			return 2
		}
		path = args[0]
	}

	s, err := store.Open(path)
	if err != nil {
		fmt.Fprintln(stderr, "DATABASE ERROR:", err)
		return 1
	}
	defer s.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.Ping(ctx); err != nil {
		fmt.Fprintln(stderr, "DATABASE HEALTH CHECK FAILED:", err)
		return 1
	}

	health, err := s.Health(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "DATABASE HEALTH CHECK FAILED:", err)
		return 1
	}

	fmt.Fprintln(stdout, "SOMAS3C SENTINEL DATABASE READY")
	fmt.Fprintln(stdout, "Path:", s.Path())
	fmt.Fprintf(stdout, "Schema version: %d\n", health.SchemaVersion)
	fmt.Fprintln(stdout, "SQLite health:", strings.ToUpper(health.SQLiteCheck))

	return 0
}
