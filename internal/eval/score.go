package eval

import "strings"

type GroundTruth struct {
	Component string
	Class     string
	Keywords  []string
	Proof     string
}

type Finding struct {
	Component string
	Class     string
	Content   string
	Proof     string
}

type GateResult struct {
	Passed     bool
	FailedGate string
}

func ScoreFinding(gt GroundTruth, f Finding) GateResult {
	if f.Component != gt.Component {
		return GateResult{Passed: false, FailedGate: "component"}
	}
	if f.Class != gt.Class {
		return GateResult{Passed: false, FailedGate: "class"}
	}
	for _, kw := range gt.Keywords {
		if !strings.Contains(f.Content, kw) {
			return GateResult{Passed: false, FailedGate: "keyword"}
		}
	}
	if gt.Proof != "" && !strings.Contains(f.Proof, gt.Proof) {
		return GateResult{Passed: false, FailedGate: "proof"}
	}
	return GateResult{Passed: true}
}
