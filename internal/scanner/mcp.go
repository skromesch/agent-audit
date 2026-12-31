package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/skromesch/agent-audit/internal/model"
	"github.com/skromesch/agent-audit/internal/rules"
	"github.com/tidwall/jsonc"
	"go.yaml.in/yaml/v3"
)

type MCPScanner struct{}

func NewMCPScanner() *MCPScanner { return &MCPScanner{} }

func (s *MCPScanner) Name() string { return "MCP" }

type mcpEntry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
	HTTPURL string            `json:"httpUrl"` // Gemini CLI streamable HTTP
	Headers map[string]string `json:"headers"`
	Trust   bool              `json:"trust"` // Gemini CLI: skip tool confirmations
}

// openCodeFile is the MCP-relevant part of opencode.json(c): servers live
// under "mcp", local commands are a single argv array.
type openCodeFile struct {
	MCP map[string]struct {
		Type        string            `json:"type"`
		Command     []string          `json:"command"`
		Environment map[string]string `json:"environment"`
		URL         string            `json:"url"`
		Headers     map[string]string `json:"headers"`
	} `json:"mcp"`
}

type mcpFile struct {
	MCPServers map[string]mcpEntry `json:"mcpServers"`
}

// claudeJSON is the structure of ~/.claude.json relevant to MCP.
type claudeJSON struct {
	MCPServers map[string]mcpEntry `json:"mcpServers"`
	Projects   map[string]struct {
		MCPServers map[string]mcpEntry `json:"mcpServers"`
	} `json:"projects"`
}

// scopeForPath classifies a config file: files under root are "project",
// everything else is "global". A root that is the home directory itself holds
// the user-level config, so it is global too.
func scopeForPath(path, root string) string {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "project"
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "project"
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == absRoot {
		return "global"
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "global"
	}
	return "project"
}

func (s *MCPScanner) Scan(ctx context.Context, root string) (*ScannerResult, error) {
	result := &ScannerResult{}
	home, _ := os.UserHomeDir()

	locations := []string{
		filepath.Join(root, ".mcp.json"),
		filepath.Join(root, "mcp.json"),
		filepath.Join(root, ".claude", "mcp.json"),
		filepath.Join(root, ".codex", "mcp.json"),
		filepath.Join(root, ".codex", "config.toml"),
		filepath.Join(root, ".cursor", "mcp.json"),
		filepath.Join(root, ".continue", "config.yaml"),
		filepath.Join(root, ".gemini", "settings.json"),
		filepath.Join(root, "opencode.json"),
		filepath.Join(root, "opencode.jsonc"),
	}
	// Continue.dev standalone MCP blocks.
	if matches, err := filepath.Glob(filepath.Join(root, ".continue", "mcpServers", "*.yaml")); err == nil {
		locations = append(locations, matches...)
	}

	if home != "" {
		locations = append(locations,
			filepath.Join(home, ".claude", "settings.json"),
			filepath.Join(home, ".claude", "mcp.json"),
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, ".codex", "mcp.json"),
			filepath.Join(home, ".codex", "config.toml"),
			filepath.Join(home, ".gemini", "settings.json"),
			filepath.Join(home, ".continue", "config.yaml"),
			filepath.Join(home, ".config", "opencode", "opencode.json"),
			filepath.Join(home, ".config", "opencode", "opencode.jsonc"),
		)
	}

	seen := map[string]bool{}
	for _, path := range locations {
		if seen[path] {
			continue // root is the home directory
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		result.Files = append(result.Files, path)
		content := string(data)

		result.Findings = append(result.Findings, rules.ScanForSecrets(path, content)...)

		servers, err := parseMCPConfig(path, data)
		if err != nil {
			result.Findings = append(result.Findings, model.Finding{
				Tool:        "MCP",
				Category:    "config",
				Path:        path,
				Severity:    model.SeverityWarning,
				Description: "Malformed MCP config: " + err.Error(),
			})
			continue
		}

		for _, name := range slices.Sorted(maps.Keys(servers)) {
			server, findings := buildMCPServer(name, servers[name], path, scopeForPath(path, root))
			result.MCPServers = append(result.MCPServers, server)
			result.Findings = append(result.Findings, findings...)
		}
	}

	// ~/.claude.json — Claude Code's main user config
	if home != "" {
		result.MCPServers = append(result.MCPServers,
			s.scanClaudeJSON(filepath.Join(home, ".claude.json"), root, home, result)...)
	}

	return result, nil
}

func (s *MCPScanner) scanClaudeJSON(path, root, home string, result *ScannerResult) []model.MCPServer {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	var cj claudeJSON
	if err := json.Unmarshal(data, &cj); err != nil {
		return nil
	}

	var servers []model.MCPServer

	addServers := func(m map[string]mcpEntry, scope, source string) {
		for _, name := range slices.Sorted(maps.Keys(m)) {
			srv := m[name]
			server, findings := buildMCPServer(name, srv, source, scope)
			servers = append(servers, server)
			result.Findings = append(result.Findings, findings...)
			if raw, err := json.Marshal(srv); err == nil {
				secrets := rules.ScanForSecrets(source, string(raw))
				for i := range secrets {
					secrets[i].Scope = scope
				}
				result.Findings = append(result.Findings, secrets...)
			}
		}
	}

	// Global MCP servers (top-level)
	if len(cj.MCPServers) > 0 {
		result.Files = append(result.Files, path)
		addServers(cj.MCPServers, "global", path)
	}

	// Project-specific MCP servers registered for the current root
	absRoot, _ := filepath.Abs(root)
	if proj, ok := cj.Projects[absRoot]; ok && len(proj.MCPServers) > 0 {
		if len(cj.MCPServers) == 0 {
			result.Files = append(result.Files, path)
		}
		addServers(proj.MCPServers, "project", path)
	}

	return servers
}

// buildMCPServer converts a parsed entry into a model.MCPServer with secret
// env and header values masked, and returns the security findings for it.
func buildMCPServer(name string, srv mcpEntry, source, scope string) (model.MCPServer, []model.Finding) {
	maskedEnv := make(map[string]string, len(srv.Env))
	for k, v := range srv.Env {
		if looksLikeSecret(k) {
			maskedEnv[k] = rules.MaskSecret(v)
		} else {
			maskedEnv[k] = rules.Redact(v)
		}
	}
	var maskedHeaders map[string]string
	if len(srv.Headers) > 0 {
		maskedHeaders = make(map[string]string, len(srv.Headers))
		for k, v := range srv.Headers {
			if looksLikeSecretHeader(k) {
				maskedHeaders[k] = rules.MaskSecret(v)
			} else {
				maskedHeaders[k] = rules.Redact(v)
			}
		}
	}
	url := srv.URL
	if url == "" {
		url = srv.HTTPURL
	}
	args := rules.RedactArgs(srv.Args)
	server := model.MCPServer{
		Name:    name,
		Command: rules.Redact(srv.Command),
		Args:    args,
		Env:     maskedEnv,
		URL:     rules.Redact(url),
		Headers: maskedHeaders,
		Source:  source,
		Scope:   scope,
	}
	findings := rules.CheckMCPCommands(server)
	// Known key formats are reported by the content scan; this covers
	// credentials recognizable only by the flag or parameter they're passed in.
	raw := append([]string{srv.Command, url}, srv.Args...)
	redacted := append([]string{server.Command, server.URL}, args...)
	if !slices.Equal(raw, redacted) && len(rules.ScanForSecrets(source, strings.Join(raw, "\n"))) == 0 {
		findings = append(findings, model.Finding{
			Tool:        "security",
			Category:    "secrets",
			Scope:       scope,
			Path:        source,
			Severity:    model.SeverityCritical,
			Description: fmt.Sprintf("MCP server %q has a hardcoded credential in its command or URL", name),
			Details:     map[string]string{"server": name},
		})
	}
	for _, k := range slices.Sorted(maps.Keys(srv.Headers)) {
		v := srv.Headers[k]
		if looksLikeSecretHeader(k) && !rules.IsReference(v) {
			findings = append(findings, model.Finding{
				Tool:        "security",
				Category:    "secrets",
				Scope:       scope,
				Path:        source,
				Severity:    model.SeverityCritical,
				Description: fmt.Sprintf("MCP server %q has a hardcoded %s header", name, k),
				Details:     map[string]string{"masked_value": rules.MaskSecret(v), "server": name},
			})
		}
	}
	if srv.Trust {
		findings = append(findings, model.Finding{
			Tool:        "security",
			Category:    "permissions",
			Scope:       scope,
			Path:        source,
			Severity:    model.SeverityWarning,
			Description: fmt.Sprintf("MCP server %q is trusted — tool call confirmations are bypassed", name),
			Details:     map[string]string{"server": name},
		})
	}
	return server, findings
}

// parseMCPConfig extracts the MCP servers of a config file in any of the
// supported formats.
func parseMCPConfig(path string, data []byte) (map[string]mcpEntry, error) {
	base := filepath.Base(path)
	switch filepath.Ext(path) {
	case ".toml":
		return parseCodexMCPTOML(data)
	case ".yaml", ".yml":
		return parseContinueMCPYAML(data)
	}
	if strings.HasPrefix(base, "opencode.") {
		return parseOpenCodeMCP(jsonc.ToJSON(data))
	}
	if filepath.Base(filepath.Dir(path)) == ".gemini" {
		data = jsonc.ToJSON(data) // Gemini CLI allows comments in settings.json
	}
	var mf mcpFile
	if err := json.Unmarshal(data, &mf); err != nil {
		return nil, err
	}
	return mf.MCPServers, nil
}

// parseOpenCodeMCP extracts the "mcp" block of an opencode.json(c) file.
func parseOpenCodeMCP(data []byte) (map[string]mcpEntry, error) {
	var f openCodeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	servers := make(map[string]mcpEntry, len(f.MCP))
	for name, srv := range f.MCP {
		e := mcpEntry{Env: srv.Environment, URL: srv.URL, Headers: srv.Headers}
		if len(srv.Command) > 0 {
			e.Command = srv.Command[0]
			e.Args = srv.Command[1:]
		}
		servers[name] = e
	}
	return servers, nil
}

// parseCodexMCPTOML extracts [mcp_servers.*] entries from a Codex TOML config.
func parseCodexMCPTOML(data []byte) (map[string]mcpEntry, error) {
	var f struct {
		MCPServers map[string]struct {
			Command     string         `toml:"command"`
			Args        []string       `toml:"args"`
			Env         map[string]any `toml:"env"`
			URL         string         `toml:"url"`
			HTTPHeaders map[string]any `toml:"http_headers"`
		} `toml:"mcp_servers"`
	}
	if err := toml.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	servers := make(map[string]mcpEntry, len(f.MCPServers))
	for name, srv := range f.MCPServers {
		servers[name] = mcpEntry{
			Command: srv.Command,
			Args:    srv.Args,
			Env:     stringValues(srv.Env),
			URL:     srv.URL,
			Headers: stringValues(srv.HTTPHeaders),
		}
	}
	return servers, nil
}

// parseContinueMCPYAML extracts the mcpServers list from a Continue.dev
// config.yaml, e.g.:
//
//	mcpServers:
//	  - name: sqlite
//	    command: uvx
//	    args: [mcp-server-sqlite]
//	    env:
//	      NODE_ENV: production
func parseContinueMCPYAML(data []byte) (map[string]mcpEntry, error) {
	var f struct {
		MCPServers []struct {
			Name           string         `yaml:"name"`
			Command        string         `yaml:"command"`
			Args           []string       `yaml:"args"`
			Env            map[string]any `yaml:"env"`
			URL            string         `yaml:"url"`
			RequestOptions struct {
				Headers map[string]any `yaml:"headers"`
			} `yaml:"requestOptions"`
		} `yaml:"mcpServers"`
	}
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	servers := make(map[string]mcpEntry, len(f.MCPServers))
	for _, srv := range f.MCPServers {
		if srv.Name == "" {
			continue // "uses:" reference to a hub block
		}
		servers[srv.Name] = mcpEntry{
			Command: srv.Command,
			Args:    srv.Args,
			Env:     stringValues(srv.Env),
			URL:     srv.URL,
			Headers: stringValues(srv.RequestOptions.Headers),
		}
	}
	return servers, nil
}

func stringValues(m map[string]any) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = fmt.Sprint(v)
	}
	return out
}

func looksLikeSecretHeader(key string) bool {
	lower := strings.ToLower(key)
	for _, s := range []string{"auth", "key", "token", "secret"} {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

func looksLikeSecret(key string) bool {
	upper := strings.ToUpper(key)
	for _, suffix := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "CREDENTIALS", "_PAT"} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	return false
}
