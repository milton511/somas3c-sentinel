package adapters

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"somas3c-sentinel/internal/store"
)

func TestHTTPAdapterName(t *testing.T) {
	a := &HTTPAdapter{}
	if got := a.Name(); got != "http" {
		t.Fatalf("Name() = %q, want %q", got, "http")
	}
}

func TestHTTPAdapterRejectsOutOfScopeTarget(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	// No approved scopes are configured for this engagement, so the scope
	// check must reject the target before any network I/O is attempted.
	a := &HTTPAdapter{
		Store:    s,
		Signer:   NoAuthSigner{},
		Method:   "GET",
		Endpoint: "https://api.evil.com/v2/vaults",
	}
	if _, err := a.Run(context.Background(), "eng-1", "task-1", "https://api.evil.com/v2/vaults", nil); err == nil {
		t.Fatal("Run() = nil error, want error for target not in the approved scope")
	}
}

func TestNoAuthSignerIsNoOp(t *testing.T) {
	if err := (NoAuthSigner{}).Sign(&http.Request{}, nil); err != nil {
		t.Fatalf("Sign() = %v, want nil", err)
	}
}
