package adapters

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"somas3c-sentinel/internal/store"
)

// targetInApprovedScope reports whether the target URL falls inside one of the
// engagement's approved scope entries. It mirrors the store's own scope
// validation: a literal IP must match an approved ip/cidr entry on the same
// port, and a hostname must match an approved domain entry on the same port.
func targetInApprovedScope(target string, scopes []store.ApprovedScope) bool {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return false
	}

	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if raw := u.Port(); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
		port = p
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		return ipScopeApproved(scopes, ip, port)
	}
	return domainScopeApproved(scopes, host, port)
}

func domainScopeApproved(scopes []store.ApprovedScope, domain string, port int) bool {
	for _, scope := range scopes {
		if scope.Kind() != "domain" || scope.Value() != domain {
			continue
		}
		if scopeHasPort(scope, port) {
			return true
		}
	}
	return false
}

func ipScopeApproved(scopes []store.ApprovedScope, ip netip.Addr, port int) bool {
	ip = ip.Unmap()
	for _, scope := range scopes {
		if !scopeHasPort(scope, port) {
			continue
		}
		switch scope.Kind() {
		case "ip":
			if allowed, err := netip.ParseAddr(scope.Value()); err == nil && allowed.Unmap() == ip {
				return true
			}
		case "cidr":
			if prefix, err := netip.ParsePrefix(scope.Value()); err == nil && prefix.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func scopeHasPort(scope store.ApprovedScope, port int) bool {
	for _, p := range scope.Ports() {
		if p == port {
			return true
		}
	}
	return false
}
