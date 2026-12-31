package rules

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/BurntSushi/toml"
	"github.com/skromesch/agent-audit/internal/model"
	"github.com/tidwall/jsonc"
	"go.yaml.in/yaml/v3"
)

type permCheck struct {
	key      string
	value    interface{}
	desc     string
	severity model.Severity
}

var permChecks = []permCheck{
	{"approval_mode", "none", "Approval mode disabled — all actions auto-approved", model.SeverityCritical},
	{"approval", "none", "Approval mode disabled — all actions auto-approved", model.SeverityCritical},
	{"sandbox", false, "Sandbox disabled in agent config", model.SeverityWarning},
	{"allow_all", true, "allow_all flag set to true", model.SeverityWarning},
	{"shell", "unrestricted", "Unrestricted shell execution enabled", model.SeverityCritical},
	// Codex config.toml (current key names).
	{"sandbox_mode", "danger-full-access", "Codex sandbox disabled (danger-full-access)", model.SeverityCritical},
	{"approval_policy", "never", "Codex approval prompts disabled (approval_policy = never)", model.SeverityWarning},
	// Claude Code settings.json.
	{"defaultMode", "bypassPermissions", "Permission prompts bypassed (defaultMode = bypassPermissions)", model.SeverityCritical},
	{"enableAllProjectMcpServers", true, "All project MCP servers auto-approved (enableAllProjectMcpServers)", model.SeverityWarning},
}

// CheckPermissions scans file content for dangerous permission configurations.
func CheckPermissions(tool, path, content string) []model.Finding {
	var findings []model.Finding
	seen := map[string]bool{}

	addFinding := func(desc string, severity model.Severity) {
		if seen[desc] {
			return
		}
		seen[desc] = true
		findings = append(findings, model.Finding{
			Tool:        tool,
			Category:    "permissions",
			Path:        path,
			Severity:    severity,
			Description: fmt.Sprintf("[%s] %s", tool, desc),
			Details:     map[string]string{"file": path},
		})
	}

	if v, ok := parseConfig(path, content); ok {
		if findWildcardAllow(v) {
			addFinding("Wildcard allow permission — unrestricted tool access", model.SeverityCritical)
		}
		// OpenCode: "permission": "allow" or "permission": {"*": "allow"}.
		if m, ok := v.(map[string]interface{}); ok && tool == "OpenCode" {
			rule, isMap := m["permission"].(map[string]interface{})
			if m["permission"] == "allow" || (isMap && rule["*"] == "allow") {
				addFinding("All tools allowed without confirmation (permission = allow)", model.SeverityWarning)
			}
		}
		for _, pc := range permChecks {
			if findJSONValue(v, pc.key, pc.value) {
				addFinding(pc.desc, pc.severity)
			}
		}
		return findings
	}

	// Prose (CLAUDE.md, rules) or a file that doesn't parse: match key/value text.
	for _, pc := range permChecks {
		re := regexp.MustCompile(fmt.Sprintf(`(?im)^[^#\n]*\b%s"?\s*[=:]\s*"?%v\b`, pc.key, pc.value))
		if re.MatchString(content) {
			addFinding(pc.desc, pc.severity)
		}
	}
	return findings
}

// parseConfig parses content into generic values, by file extension. A real
// parse means formatting, key order and comments don't affect detection.
func parseConfig(path, content string) (interface{}, bool) {
	var v interface{}
	switch filepath.Ext(path) {
	case ".toml":
		var m map[string]interface{}
		if _, err := toml.Decode(content, &m); err != nil {
			return nil, false
		}
		return m, true
	case ".yaml", ".yml":
		if err := yaml.Unmarshal([]byte(content), &v); err != nil {
			return nil, false
		}
	default:
		if err := json.Unmarshal(jsonc.ToJSON([]byte(content)), &v); err != nil {
			return nil, false
		}
	}
	return v, true
}

// findJSONValue reports whether key is set to want at any nesting depth.
func findJSONValue(v interface{}, key string, want interface{}) bool {
	switch val := v.(type) {
	case map[string]interface{}:
		if got, ok := val[key]; ok && got == want {
			return true
		}
		for _, child := range val {
			if findJSONValue(child, key, want) {
				return true
			}
		}
	case []interface{}:
		for _, item := range val {
			if findJSONValue(item, key, want) {
				return true
			}
		}
	}
	return false
}

// findWildcardAllow looks for any "allow" array (at any nesting depth, e.g.
// top-level or under "permissions") containing a literal "*" entry.
func findWildcardAllow(v interface{}) bool {
	switch val := v.(type) {
	case map[string]interface{}:
		if arr, ok := val["allow"].([]interface{}); ok {
			for _, item := range arr {
				if s, ok := item.(string); ok && s == "*" {
					return true
				}
			}
		}
		for _, child := range val {
			if findWildcardAllow(child) {
				return true
			}
		}
	case []interface{}:
		for _, item := range val {
			if findWildcardAllow(item) {
				return true
			}
		}
	}
	return false
}
