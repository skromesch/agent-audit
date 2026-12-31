package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/skromesch/agent-audit/internal/model"
)

func renderSecurity(result *model.ScanResult, width, height, scroll int) string {
	if result == nil || len(result.Findings) == 0 {
		return StyleOK.Render("✓ No security findings.")
	}

	var sb strings.Builder
	sb.WriteString(StyleHeader.Render(fmt.Sprintf("Security Findings (%d)", len(result.Findings))) + "\n\n")

	rank := map[model.Severity]int{model.SeverityCritical: 0, model.SeverityWarning: 1, model.SeverityInfo: 2}
	findings := slices.Clone(result.Findings)
	slices.SortStableFunc(findings, func(a, b model.Finding) int {
		return rank[a.Severity] - rank[b.Severity]
	})

	for _, f := range findings {
		var severityStyle lipgloss.Style
		icon := "ℹ"
		switch f.Severity {
		case model.SeverityCritical:
			severityStyle = StyleCritical
			icon = "✗"
		case model.SeverityWarning:
			severityStyle = StyleWarning
			icon = "!"
		default:
			severityStyle = StyleMuted
		}

		fmt.Fprintf(&sb, "%s [%s] %s\n",
			severityStyle.Render(icon),
			severityStyle.Render(string(f.Severity)),
			f.Description,
		)
		fmt.Fprintf(&sb, "  %s\n\n", StyleMuted.Render(f.Path))
	}
	// Wrap before clipping so long paths count towards the visible height.
	content := ansi.Hardwrap(strings.TrimRight(sb.String(), "\n"), width-6, true)
	return StyleBox.Width(width - 4).Render(clip(content, height, scroll))
}
