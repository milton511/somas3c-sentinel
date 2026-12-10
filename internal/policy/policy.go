package policy

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Engagement struct {
	ID             string
	Authorized     bool
	ExpiresAt      time.Time
	AllowedDomains []string
	AllowedCIDRs   []string
	AllowedPorts   []int
	AllowHTTP      bool
}

func (e Engagement) ValidateTarget(raw string, now time.Time) error {
	if !e.Authorized {
		return fmt.Errorf("engagement is not authorized")
	}
	if e.ID == "" {
		return fmt.Errorf("engagement ID is missing")
	}
	if e.ExpiresAt.IsZero() || !now.Before(e.ExpiresAt) {
		return fmt.Errorf("engagement authorization has expired")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid target URL: %w", err)
	}

	if u.Scheme != "https" && !(e.AllowHTTP && u.Scheme == "http") {
		return fmt.Errorf("URL scheme is not permitted")
	}
	if u.User != nil {
		return fmt.Errorf("URL credentials are not permitted")
	}
	if u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("target URL must have a host and no fragment")
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.Contains(host, "%") {
		return fmt.Errorf("invalid hostname")
	}
	if !isASCII(host) {
		return fmt.Errorf("internationalized hostnames must be converted to ASCII before scope entry")
	}

	port := 443
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid target port")
		}
		port = p
	} else if u.Scheme == "http" {
		port = 80
	}

	if !containsPort(e.AllowedPorts, port) {
		return fmt.Errorf("port %d is not authorized", port)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("special-purpose IP address is not permitted")
		}
		if !insideAllowedCIDR(ip, e.AllowedCIDRs) {
			return fmt.Errorf("IP address is outside authorized CIDR ranges")
		}
		return nil
	}

	if net.ParseIP(host) != nil {
		return fmt.Errorf("invalid IP address")
	}

	if !insideAllowedDomain(host, e.AllowedDomains) {
		return fmt.Errorf("hostname is outside authorized domains")
	}

	return nil
}

func insideAllowedDomain(host string, domains []string) bool {
	for _, candidate := range domains {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
		if d == "" || strings.ContainsAny(d, "/*:") {
			continue
		}
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func insideAllowedCIDR(ip netip.Addr, cidrs []string) bool {
	for _, raw := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func containsPort(ports []int, wanted int) bool {
	for _, p := range ports {
		if p == wanted {
			return true
		}
	}
	return false
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > 127 {
			return false
		}
	}
	return true
}
