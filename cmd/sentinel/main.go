package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"somas3c-sentinel/internal/store"
)

const version = "0.1.0-dev"

const usageText = `Somas3c Sentinel — internal security operations platform

Usage:
  sentinel help
  sentinel version
  sentinel init
  sentinel status [--json]
  sentinel doctor [--json]
  sentinel audit verify

Commands:
  init          Initialize or open the local Sentinel database
  status        Show database, control-plane and audit health
  doctor        Run local health and integrity checks
  audit verify Verify the append-only audit chain
  version       Print the Sentinel version
  help          Show this help

Existing control-plane and guarded network commands remain available:
  sentinel-admin engagement create ...
  sentinel-admin authorization ...
  sentinel-admin scope ...
  sentinel-admin audit verify
  sentinel-guard engagement ...
  sentinel-guard check ...
  sentinel-guard fetch ...

Database:
  Default: data/sentinel.db
  Override: SENTINEL_DB=/absolute/or/relative/path/to/sentinel.db

Safety:
  This command does not scan targets or start network tests.
  Network activity must use an active engagement and approved scope
  through the guarded execution path.
`

type statusReport struct {
	Product             string               `json:"product"`
	Command             string               `json:"command"`
	DatabasePath        string               `json:"database_path"`
	Health              store.HealthSnapshot `json:"health"`
	AuditIntegrity      string               `json:"audit_integrity"`
	AuditEventsVerified int                  `json:"audit_events_verified"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usageText)
		return nil
	}

	switch args[0] {
	case "help", "--help", "-h":
		if len(args) != 1 {
			return errors.New("help does not accept additional arguments")
		}
		fmt.Print(usageText)
		return nil

	case "version", "--version":
		if len(args) != 1 {
			return errors.New("version does not accept additional arguments")
		}
		fmt.Println("Somas3c Sentinel", version)
		return nil

	case "init":
		if len(args) != 1 {
			return errors.New("usage: sentinel init")
		}
		return initializeDatabase()

	case "status", "doctor":
		jsonOutput := false
		if len(args) == 2 && args[1] == "--json" {
			jsonOutput = true
		} else if len(args) != 1 {
			return errors.New("usage: sentinel " + args[0] + " [--json]")
		}
		return reportHealth(args[0], jsonOutput)

	case "audit":
		if len(args) != 2 || args[1] != "verify" {
			return errors.New("usage: sentinel audit verify")
		}
		return verifyAudit()

	default:
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usageText)
	}
}

func databasePath() string {
	if path := os.Getenv("SENTINEL_DB"); path != "" {
		return path
	}
	return "data/sentinel.db"
}

func openStore() (*store.Store, error) {
	return store.Open(databasePath())
}

func initializeDatabase() error {
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := s.Ping(ctx); err != nil {
		return fmt.Errorf("database ping failed: %w", err)
	}

	health, err := s.Health(ctx)
	if err != nil {
		return err
	}

	fmt.Println("SOMAS3C SENTINEL DATABASE READY")
	fmt.Println("Path:", s.Path())
	fmt.Println("Schema version:", health.SchemaVersion)
	fmt.Println("SQLite integrity:", health.SQLiteCheck)
	return nil
}

func reportHealth(command string, jsonOutput bool) error {
	path := databasePath()

	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf(
			"database is not initialized at %q; run `sentinel init` first",
			path,
		)
	}
	if err != nil {
		return fmt.Errorf("inspect database path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("database path must be a regular file, not a symlink or special file")
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := s.Ping(ctx); err != nil {
		return fmt.Errorf("database ping failed: %w", err)
	}

	health, err := s.Health(ctx)
	if err != nil {
		return err
	}

	verified, err := s.VerifyAuditChain(ctx)
	if err != nil {
		return fmt.Errorf("audit chain verification failed: %w", err)
	}

	report := statusReport{
		Product:             "Somas3c Sentinel",
		Command:             command,
		DatabasePath:        s.Path(),
		Health:              health,
		AuditIntegrity:      "verified",
		AuditEventsVerified: verified,
	}

	if jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}

	fmt.Println("SOMAS3C SENTINEL —", command)
	fmt.Println("Overall status: HEALTHY")
	fmt.Println("Database:", report.DatabasePath)
	fmt.Println("SQLite integrity:", health.SQLiteCheck)
	fmt.Println("Schema version:", health.SchemaVersion)
	fmt.Println("Engagements:", health.Engagements)
	fmt.Println("Active engagements:", health.ActiveEngagements)
	fmt.Println("Pending authorizations:", health.PendingAuthorizations)
	fmt.Println("Approved scope assets:", health.ApprovedScopeAssets)
	fmt.Println("Tasks:", health.Tasks)
	fmt.Println("Findings:", health.Findings)
	fmt.Println("Evidence objects:", health.EvidenceObjects)
	fmt.Println("Audit events:", health.AuditEvents)
	fmt.Println("Audit chain: VERIFIED")
	fmt.Println("Audit events verified:", verified)
	fmt.Println("Network activity: NOT STARTED")
	return nil
}

func verifyAudit() error {
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	count, err := s.VerifyAuditChain(ctx)
	if err != nil {
		return fmt.Errorf("audit verification failed: %w", err)
	}

	fmt.Println("AUDIT CHAIN VERIFIED")
	fmt.Println("Events checked:", count)
	fmt.Println("Integrity: OK")
	return nil
}
