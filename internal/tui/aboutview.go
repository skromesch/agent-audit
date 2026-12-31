package tui

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Version is set at build time via -ldflags "-X .../internal/tui.Version=...".
var Version = ""

// BuildVersion returns the injected Version, falling back to the Go module
// version (populated by `go install pkg@version`), then "(dev)".
func BuildVersion() string {
	if Version != "" {
		return Version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "(dev)"
}

func renderAbout(width, height int) string {
	toolInfo := StyleBox.Width(width - 4).Render(
		lipgloss.JoinVertical(lipgloss.Left,
			StyleHeader.Render("agent-audit"),
			StyleMuted.Render("Scan and audit AI agent configurations across tools"),
			"",
			fmt.Sprintf("%-12s %s", "Version:", BuildVersion()),
			fmt.Sprintf("%-12s %s", "Module:", "github.com/skromesch/agent-audit"),
		),
	)

	keybindings := []struct{ key, desc string }{
		{"tab / shift+tab", "next / previous tab"},
		{"q,  ctrl+c", "quit"},
		{"e", "export report.json"},
	}

	var kb strings.Builder
	kb.WriteString(StyleHeader.Render("Keybindings") + "\n")
	for _, b := range keybindings {
		fmt.Fprintf(&kb, "  %-20s %s\n",
			StyleMuted.Render(b.key),
			b.desc,
		)
	}

	keybindBox := StyleBox.Width(width - 4).Render(strings.TrimRight(kb.String(), "\n"))

	return lipgloss.JoinVertical(lipgloss.Left, toolInfo, "", keybindBox)
}
