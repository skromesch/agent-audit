package scanner

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/BurntSushi/toml"
	"github.com/skromesch/agent-audit/internal/model"
	"github.com/skromesch/agent-audit/internal/rules"
)

type CodexScanner struct{}

func NewCodexScanner() *CodexScanner { return &CodexScanner{} }

func (s *CodexScanner) Name() string { return "Codex" }

// parseCodexTOML extracts model, approval_policy and sandbox_mode from a
// Codex config.toml. Top-level keys win; otherwise the first profile (by name)
// under [profiles.<name>] or the legacy [profile.<name>] that sets the key is
// used. The legacy "approval" key is still accepted as approval_policy.
func parseCodexTOML(content string) map[string]string {
	var root map[string]any
	if _, err := toml.Decode(content, &root); err != nil {
		return nil // reported by the MCP scanner, which reads the same file
	}
	tables := []map[string]any{root}
	for _, key := range []string{"profiles", "profile"} {
		profiles, _ := root[key].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(profiles)) {
			if p, ok := profiles[name].(map[string]any); ok {
				tables = append(tables, p)
			}
		}
	}
	settings := map[string]string{}
	for _, t := range tables {
		for _, key := range []string{"model", "approval_policy", "approval", "sandbox_mode"} {
			val, ok := t[key].(string)
			if key == "approval" {
				key = "approval_policy"
			}
			if _, seen := settings[key]; ok && !seen {
				settings[key] = val
			}
		}
	}
	return settings
}

func (s *CodexScanner) Scan(ctx context.Context, root string) (*ScannerResult, error) {
	result := &ScannerResult{}

	candidates := []string{
		filepath.Join(root, "AGENTS.md"),
		filepath.Join(root, ".codex", "config.toml"),
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".codex", "config.toml"),
			filepath.Join(home, ".codex", "auth.json"),
			filepath.Join("/etc", "codex", "config.toml"),
		)
		// Per-profile overrides: $CODEX_HOME/<profile>.config.toml
		if matches, err := filepath.Glob(filepath.Join(home, ".codex", "*.config.toml")); err == nil {
			candidates = append(candidates, matches...)
		}
	} else {
		candidates = append(candidates, filepath.Join("/etc", "codex", "config.toml"))
	}

	cfg := &model.AgentConfig{Tool: "Codex", Settings: map[string]string{}}
	found := false

	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		found = true
		result.Files = append(result.Files, path)
		cfg.ConfigFiles = append(cfg.ConfigFiles, path)
		content := string(data)

		result.Findings = append(result.Findings, rules.ScanForSecrets(path, content)...)
		result.Findings = append(result.Findings, rules.CheckPermissions("Codex", path, content)...)

		if filepath.Ext(path) == ".toml" {
			for k, v := range parseCodexTOML(content) {
				cfg.Settings[k] = v
			}
		}
	}

	if found {
		result.Agent = cfg
	}
	return result, nil
}
