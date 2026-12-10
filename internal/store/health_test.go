package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestHealthSnapshot(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()

	before, err := s.Health(ctx)
	if err != nil {
		t.Fatalf("health on empty store: %v", err)
	}
	if before.SchemaVersion != schemaVersion {
		t.Fatalf("schema version = %d, want %d", before.SchemaVersion, schemaVersion)
	}
	if before.SQLiteCheck != "ok" {
		t.Fatalf("SQLite check = %q, want ok", before.SQLiteCheck)
	}
	if before.Engagements != 0 {
		t.Fatalf("initial engagements = %d, want 0", before.Engagements)
	}

	if _, err := s.CreateEngagement(ctx, "health-test", EngagementInput{
		Name: "Health test engagement",
	}); err != nil {
		t.Fatalf("create test engagement: %v", err)
	}

	after, err := s.Health(ctx)
	if err != nil {
		t.Fatalf("health after engagement creation: %v", err)
	}
	if after.Engagements != 1 {
		t.Fatalf("engagements = %d, want 1", after.Engagements)
	}
	if after.ActiveEngagements != 0 {
		t.Fatalf("active engagements = %d, want 0", after.ActiveEngagements)
	}
	if after.AuditEvents != 1 {
		t.Fatalf("audit events = %d, want 1", after.AuditEvents)
	}
}
