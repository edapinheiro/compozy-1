package acp

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	compozyconfig "github.com/compozy/compozy/internal/config"
)

func claudeMetaOptions(t *testing.T, opts StartOpts) (map[string]any, map[string]string) {
	t.Helper()
	meta, ok := claudeCodeSessionMeta(opts).(map[string]any)
	if !ok {
		t.Fatalf("claude meta missing")
	}
	options := meta["claudeCode"].(map[string]any)["options"].(map[string]any)
	return options, options["env"].(map[string]string)
}

func TestClaudeCodeOptions(t *testing.T) {
	t.Parallel()
	const bridge = "npx -y @agentclientprotocol/claude-agent-acp@latest"

	t.Run("Should keep the provider environment without claude_code", func(t *testing.T) {
		t.Parallel()
		options, env := claudeMetaOptions(t, StartOpts{Command: bridge})
		if _, ok := options["tools"]; ok {
			t.Fatalf("tools set without claude_code: %v", options["tools"])
		}
		if _, ok := options["skills"]; ok {
			t.Fatalf("skills set without claude_code")
		}
		if _, ok := env["CLAUDE_CODE_DISABLE_CLAUDE_MDS"]; ok {
			t.Fatalf("instruction files disabled without claude_code")
		}
	})

	t.Run("Should narrow tools, hide skills and skip instruction files", func(t *testing.T) {
		t.Parallel()
		off := false
		options, env := claudeMetaOptions(t, StartOpts{Command: bridge, ClaudeCode: &compozyconfig.ClaudeCodeOptions{
			Tools: []string{"Bash", "Read"}, Skills: compozyconfig.ClaudeCodeSkillsNone, InstructionFiles: &off,
		}})
		if got := options["tools"].([]string); !slices.Equal(got, []string{"Bash", "Read"}) {
			t.Fatalf("tools = %v", got)
		}
		if got := options["skills"].([]string); len(got) != 0 {
			t.Fatalf("skills = %v", got)
		}
		if env["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] != "1" {
			t.Fatalf("CLAUDE.md auto-load not disabled")
		}
	})

	t.Run("Should list only the repository skills in project mode", func(t *testing.T) {
		t.Parallel()
		cwd := t.TempDir()
		for _, name := range []string{"nova-feature", "sem-skill-md"} {
			if err := os.MkdirAll(filepath.Join(cwd, ".claude", "skills", name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(cwd, ".claude", "skills", "nova-feature", "SKILL.md"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		options, _ := claudeMetaOptions(t, StartOpts{Command: bridge, Cwd: cwd, ClaudeCode: &compozyconfig.ClaudeCodeOptions{
			Skills: compozyconfig.ClaudeCodeSkillsProject,
		}})
		if got := options["skills"].([]string); !slices.Equal(got, []string{"nova-feature"}) {
			t.Fatalf("skills = %v", got)
		}
		options, _ = claudeMetaOptions(t, StartOpts{Command: bridge, Cwd: t.TempDir(), ClaudeCode: &compozyconfig.ClaudeCodeOptions{
			Skills: compozyconfig.ClaudeCodeSkillsProject,
		}})
		if got := options["skills"].([]string); len(got) != 0 {
			t.Fatalf("skills without .claude/skills = %v", got)
		}
	})
}
