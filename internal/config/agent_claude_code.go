package config

import (
	"fmt"
	"slices"
	"strings"
)

// Claude Code skill listing modes for ClaudeCodeOptions.Skills.
const (
	ClaudeCodeSkillsAll     = "all"
	ClaudeCodeSkillsNone    = "none"
	ClaudeCodeSkillsProject = "project"
)

// ClaudeCodeOptions narrows the Claude Agent Bridge startup context of one agent.
// Every field is opt-in; the zero value keeps the provider's own environment.
type ClaudeCodeOptions struct {
	// Tools is the built-in tool allowlist (SDK `tools`); nil keeps the claude_code preset.
	Tools []string `json:"tools,omitempty"             yaml:"tools,omitempty"             toml:"tools,omitempty"`
	// Skills is "all" (default), "none", or "project": only the session cwd's .claude/skills.
	Skills string `json:"skills,omitempty"            yaml:"skills,omitempty"            toml:"skills,omitempty"`
	// InstructionFiles false stops Claude Code from auto-loading CLAUDE.md files.
	InstructionFiles *bool `json:"instruction_files,omitempty" yaml:"instruction_files,omitempty" toml:"instruction_files,omitempty"`
}

// Clone returns an independent copy, or nil.
func (o *ClaudeCodeOptions) Clone() *ClaudeCodeOptions {
	if o == nil {
		return nil
	}
	return &ClaudeCodeOptions{
		Tools:            slices.Clone(o.Tools),
		Skills:           o.Skills,
		InstructionFiles: cloneBoolRef(o.InstructionFiles),
	}
}

func normalizeClaudeCodeOptions(path string, o *ClaudeCodeOptions) (*ClaudeCodeOptions, error) {
	if o == nil {
		return nil, nil
	}
	out := o.Clone()
	out.Skills = strings.ToLower(strings.TrimSpace(out.Skills))
	switch out.Skills {
	case "", ClaudeCodeSkillsAll, ClaudeCodeSkillsNone, ClaudeCodeSkillsProject:
	default:
		return nil, fmt.Errorf("%s.skills: must be all, none or project", path)
	}
	if out.Tools != nil {
		tools := make([]string, 0, len(out.Tools))
		for _, tool := range out.Tools {
			if tool = strings.TrimSpace(tool); tool != "" {
				tools = append(tools, tool)
			}
		}
		out.Tools = tools
	}
	return out, nil
}
