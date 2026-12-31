package scanner

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/skromesch/agent-audit/internal/model"
	"github.com/skromesch/agent-audit/internal/rules"
)

type CursorScanner struct{}

func NewCursorScanner() *CursorScanner { return &CursorScanner{} }

func (s *CursorScanner) Name() string { return "Cursor" }

func (s *CursorScanner) Scan(ctx context.Context, root string) (*ScannerResult, error) {
	result := &ScannerResult{}
	cursorDir := filepath.Join(root, ".cursor")
	cfg := &model.AgentConfig{Tool: "Cursor", Settings: map[string]string{}}

	if _, err := os.Stat(cursorDir); err == nil {
		// The callback swallows per-entry errors, so WalkDir itself can't fail meaningfully.
		_ = filepath.WalkDir(cursorDir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			result.Files = append(result.Files, path)
			cfg.ConfigFiles = append(cfg.ConfigFiles, path)
			content := string(data)
			result.Findings = append(result.Findings, rules.ScanForSecrets(path, content)...)
			result.Findings = append(result.Findings, rules.CheckPermissions("Cursor", path, content)...)
			if path == filepath.Join(cursorDir, "hooks.json") {
				result.Findings = append(result.Findings, checkCursorHooks(data, path)...)
			}
			return nil
		})
	}

	// Legacy root-level rules file, still honored by Cursor for backward compatibility.
	legacyPath := filepath.Join(root, ".cursorrules")
	if data, err := os.ReadFile(legacyPath); err == nil {
		result.Files = append(result.Files, legacyPath)
		cfg.ConfigFiles = append(cfg.ConfigFiles, legacyPath)
		content := string(data)
		result.Findings = append(result.Findings, rules.ScanForSecrets(legacyPath, content)...)
		result.Findings = append(result.Findings, rules.CheckPermissions("Cursor", legacyPath, content)...)
	}

	// User-level hooks run in every project.
	if home, err := os.UserHomeDir(); err == nil {
		hooksPath := filepath.Join(home, ".cursor", "hooks.json")
		if data, err := os.ReadFile(hooksPath); err == nil && !slices.Contains(result.Files, hooksPath) {
			result.Files = append(result.Files, hooksPath)
			cfg.ConfigFiles = append(cfg.ConfigFiles, hooksPath)
			result.Findings = append(result.Findings, rules.ScanForSecrets(hooksPath, string(data))...)
			result.Findings = append(result.Findings, checkCursorHooks(data, hooksPath)...)
		}
	}

	if len(result.Files) > 0 {
		result.Agent = cfg
	}
	return result, nil
}

// checkCursorHooks checks the commands of a Cursor hooks.json:
// { "hooks": { "<eventName>": [ {"command": "..."} ] } }
func checkCursorHooks(data []byte, path string) []model.Finding {
	var f struct {
		Hooks map[string][]struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &f) != nil {
		return nil
	}
	var findings []model.Finding
	for _, event := range slices.Sorted(maps.Keys(f.Hooks)) {
		for _, h := range f.Hooks[event] {
			findings = append(findings, rules.CheckHookCommands(event, h.Command, path)...)
		}
	}
	return findings
}
