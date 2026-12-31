package tui

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/skromesch/agent-audit/internal/model"
)

func renderOverview(result *model.ScanResult, width, height, scroll int) string {
	if result == nil {
		return StyleMuted.Render("Scanning...")
	}

	inner := width - 6
	var sb strings.Builder

	sb.WriteString(StyleTitle.Render("agent-audit") + "\n")
	sb.WriteString(StyleMuted.Render("Root: "+result.Root) + "\n\n")

	if len(result.Agents) == 0 {
		sb.WriteString(StyleMuted.Render("No agents detected.") + "\n")
		return StyleBox.Width(width - 2).Render(strings.TrimRight(sb.String(), "\n"))
	}

	// Build a set of config files per agent for MCP matching
	agentFiles := map[string]map[string]bool{}
	for _, a := range result.Agents {
		set := map[string]bool{}
		for _, f := range a.ConfigFiles {
			set[f] = true
		}
		agentFiles[a.Tool] = set
	}

	for _, a := range result.Agents {
		sb.WriteString(divider(a.Tool, inner) + "\n\n")

		// Skills
		skillCount, projectSkills, globalSkills := 0, 0, 0
		for _, sk := range result.Skills {
			if sk.Agent == a.Tool {
				skillCount++
				if sk.Scope == "project" {
					projectSkills++
				} else {
					globalSkills++
				}
			}
		}

		// MCP servers whose source file belongs to this agent
		mcpCount := 0
		for _, m := range result.MCPServers {
			if agentFiles[a.Tool][m.Source] {
				mcpCount++
			}
		}

		// Findings
		critCount, warnCount := 0, 0
		for _, f := range result.Findings {
			if f.Tool == a.Tool {
				switch f.Severity {
				case model.SeverityCritical:
					critCount++
				case model.SeverityWarning:
					warnCount++
				}
			}
		}

		// Stats block
		detail := fmt.Sprintf("(%d project, %d global)", projectSkills, globalSkills)
		fmt.Fprintf(&sb, "  %-16s %s  %s\n",
			"Skills",
			StyleOK.Render(fmt.Sprintf("%d", skillCount)),
			StyleMuted.Render(detail),
		)
		fmt.Fprintf(&sb, "  %-16s %s\n", "MCP Servers", StyleOK.Render(fmt.Sprintf("%d", mcpCount)))
		for _, k := range slices.Sorted(maps.Keys(a.Settings)) {
			fmt.Fprintf(&sb, "  %-16s %s\n", k, StyleMuted.Render(a.Settings[k]))
		}
		fmt.Fprintf(&sb, "  %-16s %s\n", "Critical", StyleCritical.Render(fmt.Sprintf("%d", critCount)))
		fmt.Fprintf(&sb, "  %-16s %s\n", "Warnings", StyleWarning.Render(fmt.Sprintf("%d", warnCount)))

		// Config files
		if len(a.ConfigFiles) > 0 {
			sb.WriteString("\n  " + StyleMuted.Render("Config files:") + "\n")
			for _, f := range a.ConfigFiles {
				fmt.Fprintf(&sb, "    %s\n", f)
			}
		}
		sb.WriteString("\n")
	}

	content := strings.TrimRight(sb.String(), "\n")
	return StyleBox.Width(width - 2).Render(clip(content, height, scroll))
}

// clip returns the part of content visible in a box of the given outer height.
func clip(content string, height, scroll int) string {
	lines := strings.Split(content, "\n")
	available := max(height-2, 1) // box borders take 2 rows
	scroll = max(min(scroll, len(lines)-available), 0)
	return strings.Join(lines[scroll:min(scroll+available, len(lines))], "\n")
}

func divider(label string, width int) string {
	prefix := "── " + label + " "
	dashes := width - len(prefix)
	if dashes < 2 {
		dashes = 2
	}
	return StyleHeader.Render(prefix + strings.Repeat("─", dashes))
}
