package skills

// Skill is a parsed cybersecurity skill from a SKILL.md file.
type Skill struct {
	Name         string
	MitreAttack  []string
	Raw          string
}
