package adapters

import "testing"

func TestDefaultRegistry(t *testing.T) {
	reg := DefaultRegistry(nil)
	for _, key := range []string{"nmap", "httpx", "ffuf", "nuclei", "http", "sqlmap", "dalfox"} {
		if _, ok := reg[key]; !ok {
			t.Errorf("registry missing key %q", key)
		}
	}
	if len(reg) != 7 {
		t.Errorf("registry has %d keys, want 7", len(reg))
	}
}
