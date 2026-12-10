package store

import (
	"context"
	"testing"
	"time"
)

func auditRowCount(t *testing.T, s *Store) int {
	t.Helper()
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM audit_events").Scan(&count); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	return count
}

func TestAppendToolAudit(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	before := auditRowCount(t, s)

	err := s.AppendToolAudit(
		ctx,
		"",
		"",
		"nmap",
		0,
		"sha256:abc123",
		150*time.Millisecond,
	)
	if err != nil {
		t.Fatalf("AppendToolAudit: %v", err)
	}

	after := auditRowCount(t, s)
	if after != before+1 {
		t.Fatalf("audit row count = %d, want %d (increase of 1)", after, before+1)
	}
}
