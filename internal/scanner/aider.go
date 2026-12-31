package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/skromesch/agent-audit/internal/model"
	"github.com/skromesch/agent-audit/internal/rules"
	"go.yaml.in/yaml/v3"
)

type AiderScanner struct{}

func NewAiderScanner() *AiderScanner { return &AiderScanner{} }

func (s *AiderScanner) Name() string { return "Aider" }

func (s *AiderScanner) Scan(ctx context.Context, root string) (*ScannerResult, error) {
	result := &ScannerResult{}
	cfg := &model.AgentConfig{Tool: "Aider", Settings: map[string]string{}}
	found := false

	scanDotAiderFiles := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasPrefix(name, ".aider") {
				continue
			}
			path := filepath.Join(dir, name)
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			found = true
			result.Files = append(result.Files, path)
			cfg.ConfigFiles = append(cfg.ConfigFiles, path)
			content := string(data)
			result.Findings = append(result.Findings, rules.ScanForSecrets(path, content)...)

			if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
				var conf struct {
					Model string `yaml:"model"`
				}
				if yaml.Unmarshal(data, &conf) == nil && conf.Model != "" {
					// Home config is scanned first; the project-root config
					// (scanned later) takes priority, matching aider's own
					// home < git-root < cwd config precedence.
					cfg.Settings["model"] = conf.Model
				}
			}
		}
	}

	// Aider looks for .aider* config files in the current directory and the
	// home directory (loaded in that order, home first, current dir wins on conflict).
	if home, err := os.UserHomeDir(); err == nil {
		scanDotAiderFiles(home)
	}
	scanDotAiderFiles(root)

	// .env defaults to the git root and can hold AIDER_* / provider API keys.
	envPath := filepath.Join(root, ".env")
	if data, err := os.ReadFile(envPath); err == nil {
		found = true
		result.Files = append(result.Files, envPath)
		cfg.ConfigFiles = append(cfg.ConfigFiles, envPath)
		result.Findings = append(result.Findings, rules.ScanForSecrets(envPath, string(data))...)
	}

	if found {
		result.Agent = cfg
	}
	return result, nil
}
