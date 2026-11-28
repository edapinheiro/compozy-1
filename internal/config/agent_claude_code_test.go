package config

import (
	"context"
	"slices"
	"testing"

	"github.com/compozy/compozy/internal/resources"
)

func TestParseAgentDefClaudeCodeOptions(t *testing.T) {
	t.Parallel()

	t.Run("Should parse and normalize claude_code", func(t *testing.T) {
		t.Parallel()
		agent, err := ParseAgentDef([]byte("---\nname: qa\nprovider: claude\nclaude_code:\n  tools: [Bash, \" Read \"]\n" +
			"  skills: None\n  instruction_files: false\n---\n\nPrompt.\n"))
		if err != nil {
			t.Fatalf("ParseAgentDef() error = %v", err)
		}
		got := agent.ClaudeCode
		if got == nil || !slices.Equal(got.Tools, []string{"Bash", "Read"}) || got.Skills != ClaudeCodeSkillsNone ||
			got.InstructionFiles == nil || *got.InstructionFiles {
			t.Fatalf("ClaudeCode = %#v", got)
		}
		if cloned := CloneAgentDef(agent).ClaudeCode; cloned == got || !slices.Equal(cloned.Tools, got.Tools) {
			t.Fatalf("clone shares or drops claude_code: %#v", cloned)
		}
	})

	t.Run("Should reject an unknown skills mode", func(t *testing.T) {
		t.Parallel()
		if _, err := ParseAgentDef([]byte("---\nname: qa\nclaude_code:\n  skills: some\n---\n\nPrompt.\n")); err == nil {
			t.Fatal("ParseAgentDef() accepted skills: some")
		}
	})

	t.Run("Should leave claude_code nil when absent", func(t *testing.T) {
		t.Parallel()
		agent, err := ParseAgentDef([]byte("---\nname: qa\n---\n\nPrompt.\n"))
		if err != nil || agent.ClaudeCode != nil {
			t.Fatalf("ParseAgentDef() = %#v, %v", agent.ClaudeCode, err)
		}
	})

	t.Run("Should keep claude_code through resource validation", func(t *testing.T) {
		t.Parallel()
		agent, err := ParseAgentDef([]byte("---\nname: qa\nprovider: claude\nclaude_code:\n  tools: [Bash]\n---\n\nPrompt.\n"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := validateAgentResourceSpec(context.Background(), resources.ResourceScope{Kind: resources.ResourceScopeKindUser}, agent)
		if err != nil {
			t.Fatalf("validateAgentResourceSpec() error = %v", err)
		}
		if got.ClaudeCode == nil || !slices.Equal(got.ClaudeCode.Tools, []string{"Bash"}) {
			t.Fatalf("ClaudeCode lost: %#v", got.ClaudeCode)
		}
	})
}
