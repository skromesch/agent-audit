package tui

import (
	"image/color"

	"charm.land/lipgloss/v2"
)

var (
	colorBase, colorMuted, colorAccent, colorCrit, colorWarn, colorOK, colorTab, colorTabSel, colorBorder color.Color

	StyleBase      lipgloss.Style
	StyleTitle     lipgloss.Style
	StyleTab       lipgloss.Style
	StyleTabActive lipgloss.Style
	StyleTabBar    lipgloss.Style
	StyleCritical  lipgloss.Style
	StyleWarning   lipgloss.Style
	StyleOK        lipgloss.Style
	StyleMuted     lipgloss.Style
	StyleBox       lipgloss.Style
	StyleHeader    lipgloss.Style
	StyleStatusBar lipgloss.Style
)

func init() { setStyles(true) }

// setStyles builds the palette for a dark or light terminal background.
func setStyles(dark bool) {
	pick := lipgloss.LightDark(dark)
	color := func(light, dark string) color.Color {
		return pick(lipgloss.Color(light), lipgloss.Color(dark))
	}

	colorBase = color("#1a1a2e", "#e2e8f0")
	colorMuted = color("#6b7280", "#94a3b8")
	colorAccent = color("#3b82f6", "#60a5fa")
	colorCrit = color("#dc2626", "#f87171")
	colorWarn = color("#d97706", "#fbbf24")
	colorOK = color("#059669", "#34d399")
	colorTab = color("#374151", "#cbd5e1")
	colorTabSel = color("#1d4ed8", "#93c5fd")
	colorBorder = color("#d1d5db", "#334155")

	StyleBase = lipgloss.NewStyle().Foreground(colorBase)

	StyleTitle = lipgloss.NewStyle().
		Bold(true).
		Foreground(colorAccent).
		MarginBottom(1)

	StyleTab = lipgloss.NewStyle().
		Padding(0, 2).
		Foreground(colorTab)

	StyleTabActive = lipgloss.NewStyle().
		Padding(0, 2).
		Foreground(colorTabSel).
		Bold(true).
		Underline(true)

	StyleTabBar = lipgloss.NewStyle().
		BorderStyle(lipgloss.NormalBorder()).
		BorderBottom(true).
		BorderForeground(colorBorder).
		MarginBottom(1)

	StyleCritical = lipgloss.NewStyle().Foreground(colorCrit).Bold(true)
	StyleWarning = lipgloss.NewStyle().Foreground(colorWarn).Bold(true)
	StyleOK = lipgloss.NewStyle().Foreground(colorOK)
	StyleMuted = lipgloss.NewStyle().Foreground(colorMuted)

	StyleBox = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorBorder).
		Padding(0, 1)

	StyleHeader = lipgloss.NewStyle().
		Bold(true).
		Foreground(colorAccent).
		PaddingBottom(1)

	StyleStatusBar = lipgloss.NewStyle().
		Foreground(colorMuted).
		PaddingTop(1)
}
