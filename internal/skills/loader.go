package skills

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type frontmatter struct {
	Name        string   `yaml:"name"`
	MitreAttack []string `yaml:"mitre_attack"`
}

// LoadSkill reads a SKILL.md file, parses its YAML frontmatter, and
// returns the skill with its name, MITRE ATT&CK technique IDs, and raw content.
func LoadSkill(path string) (*Skill, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read skill: %w", err)
	}

	raw := string(data)
	fm, body, err := splitFrontmatter(raw)
	if err != nil {
		return nil, err
	}

	var meta frontmatter
	if err := yaml.Unmarshal([]byte(fm), &meta); err != nil {
		return nil, fmt.Errorf("parse frontmatter: %w", err)
	}

	return &Skill{
		Name:        meta.Name,
		MitreAttack: meta.MitreAttack,
		Raw:         body,
	}, nil
}

func splitFrontmatter(raw string) (string, string, error) {
	if !strings.HasPrefix(raw, "---\n") {
		return "", "", fmt.Errorf("missing YAML frontmatter")
	}
	rest := raw[4:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return "", "", fmt.Errorf("unterminated YAML frontmatter")
	}
	fm := rest[:end]
	body := rest[end+len("\n---"):]
	if strings.HasPrefix(body, "\n") {
		body = body[1:]
	}
	return fm, body, nil
}
