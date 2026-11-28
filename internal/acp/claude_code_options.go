package acp

import (
	"os"
	"path/filepath"
	"slices"

	compozyconfig "github.com/compozy/compozy/internal/config"
)

// applyClaudeCodeOptions narrows a Claude Agent Bridge session to the agent's
// claude_code options: the built-in tool allowlist, the skill listing, and
// CLAUDE.md auto-loading. Each one shrinks the context every turn re-sends.
func applyClaudeCodeOptions(o *compozyconfig.ClaudeCodeOptions, cwd string, options map[string]any, env map[string]string) {
	if o == nil {
		return
	}
	if o.Tools != nil {
		options["tools"] = slices.Clone(o.Tools)
	}
	switch o.Skills {
	case compozyconfig.ClaudeCodeSkillsNone:
		options["skills"] = []string{}
	case compozyconfig.ClaudeCodeSkillsProject:
		options["skills"] = projectSkillNames(cwd)
	}
	if o.InstructionFiles != nil && !*o.InstructionFiles {
		env["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] = "1"
	}
}

// projectSkillNames lists the skills the repository itself ships in
// <cwd>/.claude/skills, so user-level and synced skills stay out of the listing.
func projectSkillNames(cwd string) []string {
	names := []string{}
	if cwd == "" {
		return names
	}
	entries, err := os.ReadDir(filepath.Join(cwd, ".claude", "skills"))
	if err != nil {
		return names
	}
	for _, entry := range entries {
		if _, err := os.Stat(filepath.Join(cwd, ".claude", "skills", entry.Name(), "SKILL.md")); err == nil {
			names = append(names, entry.Name())
		}
	}
	return names
}
