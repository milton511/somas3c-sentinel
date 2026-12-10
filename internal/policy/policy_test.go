package policy

import (
	"strings"
	"testing"
	"time"
)

func testEngagement() Engagement {
	return Engagement{
		ID:             "test-engagement",
		Authorized:     true,
		ExpiresAt:      time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		AllowedDomains: []string{"example.com"},
		AllowedCIDRs:   []string{"192.0.2.0/24"},
		AllowedPorts:   []int{443},
	}
}

func TestValidateTarget(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name string
		url  string
		edit func(*Engagement)
		want string
	}{
		{"authorized domain", "https://example.com", nil, ""},
		{"authorized subdomain", "https://api.example.com/v1", nil, ""},
		{"domain boundary bypass", "https://example.com.attacker.test", nil, "outside authorized"},
		{"unrelated domain", "https://attacker.test", nil, "outside authorized"},
		{"HTTP rejected", "http://example.com", nil, "scheme"},
		{"unauthorized port", "https://example.com:8443", nil, "port"},
		{"URL credentials", "https://user:pass@example.com", nil, "credentials"},
		{"expired authorization", "https://example.com", func(e *Engagement) {
			e.ExpiresAt = now
		}, "expired"},
		{"missing authorization", "https://example.com", func(e *Engagement) {
			e.Authorized = false
		}, "not authorized"},
		{"authorized documentation IP", "https://192.0.2.10", nil, ""},
		{"unauthorized IP", "https://192.0.3.10", nil, "outside authorized CIDR"},
		{"localhost rejected", "https://127.0.0.1", nil, "outside authorized CIDR"},
		{"HTTP explicitly allowed", "http://example.com", func(e *Engagement) {
			e.AllowHTTP = true
			e.AllowedPorts = []int{80}
		}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := testEngagement()
			if tt.edit != nil {
				tt.edit(&e)
			}

			err := e.ValidateTarget(tt.url, now)
			if tt.want == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
		})
	}
}
