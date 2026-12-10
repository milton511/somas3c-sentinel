package adapters

import "testing"

func TestTechniqueAllowed(t *testing.T) {
	a := &NmapAdapter{}

	if !TechniqueAllowed(a, "T1046") {
		t.Error("nmap should allow T1046")
	}
	if TechniqueAllowed(a, "T1190") {
		t.Error("nmap should reject T1190")
	}
}
