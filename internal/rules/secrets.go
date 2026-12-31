package rules

import (
	"fmt"
	"regexp"

	"github.com/skromesch/agent-audit/internal/model"
)

var secretPatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	// Provider keys are recognized by value: credential files store them under
	// arbitrary names ("key", "apiKey"). Anthropic must precede OpenAI because
	// sk-ant- also matches sk-.
	{"Anthropic API Key", regexp.MustCompile(`()\b(sk-ant-[a-zA-Z0-9\-_]{16,})`)},
	{"OpenAI API Key", regexp.MustCompile(`()\b(sk-[a-zA-Z0-9\-_]{20,})`)},
	{"GitHub Token", regexp.MustCompile(`()\b(gh[pousr]_[a-zA-Z0-9]{36,})`)},
	{"GitHub Fine-grained Token", regexp.MustCompile(`()(github_pat_[a-zA-Z0-9_]{60,})`)},
	{"Google API Key", regexp.MustCompile(`()(AIza[0-9A-Za-z\-_]{35})`)},
	{"Bearer Token", regexp.MustCompile(`(?i)(Bearer)\s+([a-zA-Z0-9\-_.=]{20,})`)},
	{"Generic API Key", regexp.MustCompile(`(?i)"?([a-zA-Z_]{3,}_(?:API_KEY|TOKEN|SECRET|PASSWORD))"?\s*[=:]\s*"?([a-zA-Z0-9\-_]{16,})`)},
	{"Generic API Key", regexp.MustCompile(`(?i)\b(api[_-]?key)"?\s*[=:]\s*"?([a-zA-Z0-9\-_]{16,})`)},
}

// envVarName matches values that name an environment variable, e.g.
// "apiKey": "ANTHROPIC_API_KEY".
var envVarName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)

const maskFill = "************"

// ScanForSecrets scans content for secret patterns and returns findings.
// Each unique (name, value) pair produces at most one finding.
func ScanForSecrets(path, content string) []model.Finding {
	seen := map[string]bool{}
	var findings []model.Finding
	for _, sp := range secretPatterns {
		matches := sp.pattern.FindAllStringSubmatch(content, -1)
		for _, m := range matches {
			if len(m) < 3 || envVarName.MatchString(m[2]) {
				continue
			}
			// Deduplicate by secret value across all patterns.
			if seen[m[2]] {
				continue
			}
			seen[m[2]] = true
			masked := MaskSecret(m[2])
			findings = append(findings, model.Finding{
				Tool:        "security",
				Category:    "secrets",
				Path:        path,
				Severity:    model.SeverityCritical,
				Description: fmt.Sprintf("%s detected in config file", sp.name),
				Details:     map[string]string{"masked_value": masked},
			})
		}
	}
	return findings
}

// MaskSecret masks a secret value. The first 3 and last 4 characters are kept
// for identification, but only when that reveals less than half of the value.
func MaskSecret(value string) string {
	if len(value) < 15 {
		return maskFill
	}
	return value[:3] + maskFill + value[len(value)-4:]
}
