package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/skromesch/agent-audit/internal/model"
)

type dangerousPattern struct {
	re     *regexp.Regexp
	label  string
	reason string
}

// cmdStart anchors a command name so that "--platform x" or "--rm x" don't
// read as rm.
const cmdStart = `(?:^|[\s;&|("'` + "`" + `/])`

const pipeToShell = `\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b`

var dangerousPatterns = []dangerousPattern{
	{regexp.MustCompile(cmdStart + `rm\s`), "rm", "destructive file removal"},
	{regexp.MustCompile(cmdStart + `sudo\b`), "sudo", "privilege escalation"},
	{regexp.MustCompile(cmdStart + `(?:curl|wget)\s[^|]*` + pipeToShell), "curl|sh", "remote code execution via pipe"},
	{regexp.MustCompile(cmdStart + `chmod\s+(?:-R\s+)?0?777\b`), "chmod 777", "world-writable permissions"},
	{regexp.MustCompile(`eval\s+"?\$\(`), "eval $(", "arbitrary code execution"},
	{regexp.MustCompile(pipeToShell), "|sh", "piped shell execution"},
}

// CheckMCPCommands inspects the command and args of an MCP server for dangerous patterns.
func CheckMCPCommands(server model.MCPServer) []model.Finding {
	combined := server.Command + " " + strings.Join(server.Args, " ")
	shown := Redact(server.Command) + " " + strings.Join(RedactArgs(server.Args), " ")
	var findings []model.Finding
	for _, dp := range matchDangerousPatterns(combined) {
		findings = append(findings, model.Finding{
			Tool:        "security",
			Category:    "dangerous-commands",
			Scope:       server.Scope,
			Path:        server.Source,
			Severity:    model.SeverityWarning,
			Description: fmt.Sprintf("MCP server %q uses %s (%s)", server.Name, dp.label, dp.reason),
			Details:     map[string]string{"command": shown, "server": server.Name},
		})
	}
	return findings
}

// CheckHookCommands inspects a Claude Code hook's shell command for dangerous patterns.
func CheckHookCommands(hookName, command, source string) []model.Finding {
	var findings []model.Finding
	for _, dp := range matchDangerousPatterns(command) {
		findings = append(findings, model.Finding{
			Tool:        "security",
			Category:    "dangerous-commands",
			Path:        source,
			Severity:    model.SeverityWarning,
			Description: fmt.Sprintf("Hook %q uses %s (%s)", hookName, dp.label, dp.reason),
			Details:     map[string]string{"command": Redact(command), "hook": hookName},
		})
	}
	return findings
}

// matchDangerousPatterns returns the dangerousPatterns entries found in command.
func matchDangerousPatterns(command string) []dangerousPattern {
	var matches []dangerousPattern
	download := false
	for _, dp := range dangerousPatterns {
		if !dp.re.MatchString(command) || (dp.label == "|sh" && download) {
			continue // a download piped to a shell is already reported as such
		}
		download = download || dp.label == "curl|sh"
		matches = append(matches, dp)
	}
	return matches
}
