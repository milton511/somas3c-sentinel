package adapters

import "somas3c-sentinel/internal/store"

// DefaultRegistry returns the default set of tool adapters keyed by adapter name.
func DefaultRegistry(s *store.Store) map[string]Adapter {
	return map[string]Adapter{
		"nmap":   &NmapAdapter{Store: s, Ports: []int{80, 443, 8080, 8443}},
		"httpx":  &HttpxAdapter{Store: s},
		"ffuf":   &FfufAdapter{Store: s, Wordlist: "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"},
		"nuclei": &NucleiAdapter{Store: s, Severity: "low,medium,high,critical"},
		"sqlmap": &SqlmapAdapter{Store: s, Level: 1, Risk: 1},
		"dalfox": &DalfoxAdapter{Store: s},
		"http":   &HTTPAdapter{Store: s, Signer: NoAuthSigner{}, Method: "GET", Endpoint: ""},
	}
}
