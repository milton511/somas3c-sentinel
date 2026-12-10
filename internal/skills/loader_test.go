package skills

import (
	"strings"
	"testing"
)

const testSkillPath = "../../research/Anthropic-Cybersecurity-Skills/skills/auditing-aws-s3-bucket-permissions/SKILL.md"

func TestLoadSkill(t *testing.T) {
	s, err := LoadSkill(testSkillPath)
	if err != nil {
		t.Fatalf("LoadSkill: %v", err)
	}

	if s.Name != "auditing-aws-s3-bucket-permissions" {
		t.Errorf("Name = %q, want %q", s.Name, "auditing-aws-s3-bucket-permissions")
	}

	if len(s.MitreAttack) < 1 {
		t.Fatalf("MitreAttack is empty, want at least one T-id")
	}
	for _, id := range s.MitreAttack {
		if !strings.HasPrefix(id, "T") {
			t.Errorf("MitreAttack entry %q does not start with T", id)
		}
	}

	if !strings.Contains(s.Raw, "Auditing AWS S3 Bucket Permissions") {
		t.Error("Raw does not contain the skill body")
	}
}
