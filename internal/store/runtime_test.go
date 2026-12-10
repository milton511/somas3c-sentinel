package store

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fakeResolver map[string][]net.IPAddr

func (f fakeResolver) LookupIPAddr(
	_ context.Context,
	host string,
) ([]net.IPAddr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no test DNS record", Name: host}
	}
	return ips, nil
}

func fakeIP(value string) net.IPAddr {
	return net.IPAddr{IP: net.ParseIP(value)}
}

func createActiveRuntimeEngagement(t *testing.T, s *Store) string {
	t.Helper()
	ctx := context.Background()

	engagementID, err := s.CreateEngagement(ctx, "runtime-test", EngagementInput{
		Name:    "Runtime Guard Test",
		Client:  "Local test fixture",
		Purpose: "Runtime policy tests",
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	authID, err := s.AddAuthorization(ctx, "runtime-test", AuthorizationInput{
		EngagementID:   engagementID,
		DocumentRef:    "fixture-only.txt",
		DocumentSHA256: strings.Repeat("c", 64),
		SignedBy:       "Test Owner",
		StartsAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveAuthorization(ctx, "runtime-approver", authID); err != nil {
		t.Fatal(err)
	}

	scopeID, err := s.AddScopeAsset(ctx, "runtime-test", ScopeInput{
		EngagementID: engagementID,
		Kind:         "domain",
		Value:        "example.com",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "runtime-approver", scopeID); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateEngagement(ctx, "runtime-approver", engagementID); err != nil {
		t.Fatal(err)
	}
	return engagementID
}

func TestRuntimeGuardReturnsPinnedPlan(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	resolver := fakeResolver{
		"example.com": {
			fakeIP("8.8.8.8"),
			fakeIP("1.1.1.1"),
		},
	}

	plan, err := s.AuthorizeURL(
		context.Background(),
		engagementID,
		"https://example.com/login",
		resolver,
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Port != 443 {
		t.Fatalf("port = %d, want 443", plan.Port)
	}
	if plan.TLSName != "example.com" {
		t.Fatalf("TLS name = %q", plan.TLSName)
	}
	if len(plan.Addresses) != 2 {
		t.Fatalf("pinned address count = %d, want 2", len(plan.Addresses))
	}
	if plan.Addresses[0] != "1.1.1.1" || plan.Addresses[1] != "8.8.8.8" {
		t.Fatalf("unexpected pinned addresses: %v", plan.Addresses)
	}
	if plan.ValidUntil == "" {
		t.Fatal("plan expiry was not set")
	}
}

func TestRuntimeGuardRequiresExactHostnameAndPort(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	resolver := fakeResolver{
		"sub.example.com": {fakeIP("8.8.8.8")},
		"example.com":     {fakeIP("8.8.8.8")},
	}

	_, err := s.AuthorizeURL(
		context.Background(), engagementID,
		"https://sub.example.com/", resolver,
	)
	if err == nil {
		t.Fatal("unapproved subdomain unexpectedly passed")
	}

	_, err = s.AuthorizeURL(
		context.Background(), engagementID,
		"https://example.com:8443/", resolver,
	)
	if err == nil {
		t.Fatal("unapproved port unexpectedly passed")
	}
}

func TestRuntimeGuardBlocksPrivateDNSRebinding(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	resolver := fakeResolver{
		"example.com": {fakeIP("10.20.0.8")},
	}
	_, err := s.AuthorizeURL(
		context.Background(), engagementID,
		"https://example.com/", resolver,
	)
	if err == nil {
		t.Fatal("private DNS answer passed without explicit IP/CIDR scope")
	}
}

func TestRuntimeGuardAllowsExplicitPrivateIPScope(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID := createActiveRuntimeEngagement(t, s)

	scopeID, err := s.AddScopeAsset(ctx, "runtime-test", ScopeInput{
		EngagementID: engagementID,
		Kind:         "cidr",
		Value:        "10.20.0.0/24",
		Ports:        []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveScopeAsset(ctx, "runtime-approver", scopeID); err != nil {
		t.Fatal(err)
	}

	resolver := fakeResolver{
		"example.com": {fakeIP("10.20.0.8")},
	}
	plan, err := s.AuthorizeURL(
		ctx, engagementID, "https://example.com/", resolver,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Addresses) != 1 || plan.Addresses[0] != "10.20.0.8" {
		t.Fatalf("unexpected private pinned address: %v", plan.Addresses)
	}
}

func TestRuntimeGuardRequiresExplicitIPScope(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	_, err := s.AuthorizeURL(
		context.Background(), engagementID,
		"https://8.8.8.8/",
		nil,
	)
	if err == nil {
		t.Fatal("public IP literal passed without an explicit IP scope")
	}
}

func TestRuntimeGuardRejectsHTTPAndLoopback(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)

	_, err := s.AuthorizeURL(
		context.Background(), engagementID,
		"http://example.com/",
		fakeResolver{"example.com": {fakeIP("8.8.8.8")}},
	)
	if err == nil {
		t.Fatal("HTTP URL unexpectedly passed")
	}

	// Even an explicitly scoped loopback address must not become a worker target.
	loopback := netip.MustParseAddr("127.0.0.1")
	if !hardBlockedIP(loopback) {
		t.Fatal("loopback address was not hard-blocked")
	}
}

func TestRuntimeGuardRequiresActiveEngagement(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	engagementID := createActiveRuntimeEngagement(t, s)

	if err := s.PauseEngagement(ctx, "operator", engagementID); err != nil {
		t.Fatal(err)
	}
	_, err := s.AuthorizeURL(
		ctx, engagementID, "https://example.com/",
		fakeResolver{"example.com": {fakeIP("8.8.8.8")}},
	)
	if err == nil {
		t.Fatal("paused engagement passed runtime authorization")
	}

	if err := s.ActivateEngagement(ctx, "operator", engagementID); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeGuardAuditChain(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	createActiveRuntimeEngagement(t, s)

	count, err := s.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if count != 6 {
		t.Fatalf("audit event count = %d, want 6", count)
	}
}
