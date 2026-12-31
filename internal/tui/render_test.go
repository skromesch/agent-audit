package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/skromesch/agent-audit/internal/model"
)

func sampleResult() *model.ScanResult {
	return &model.ScanResult{
		Root:      "/test/project",
		ScannedAt: time.Now(),
		Agents: []model.AgentConfig{
			{Tool: "Claude Code", ConfigFiles: []string{"/test/.claude/settings.json"}, Settings: map[string]string{"model": "claude-opus-4-5"}},
		},
		MCPServers: []model.MCPServer{
			{Name: "filesystem", Command: "node", Args: []string{"server.js"}, Source: "/test/.mcp.json"},
		},
		Skills: []model.Skill{
			{Name: "my-skill", Description: "Does something", Valid: true, Path: "/test/skills/my-skill"},
			{Name: "broken", Valid: false, Issues: []string{"missing skill.md"}, Path: "/test/skills/broken"},
		},
		Findings: []model.Finding{
			{Tool: "security", Category: "secrets", Severity: model.SeverityCritical, Description: "API key found", Path: "/test/.claude/settings.json"},
			{Tool: "security", Category: "dangerous-commands", Severity: model.SeverityWarning, Description: "curl|sh detected", Path: "/test/.mcp.json"},
		},
		ConfigFiles: []string{"/test/.claude/settings.json", "/test/.mcp.json"},
	}
}

func TestRenderOverview(t *testing.T) {
	out := renderOverview(sampleResult(), 80, 24, 0)
	if !strings.Contains(out, "Claude Code") {
		t.Error("overview should contain agent name")
	}
}

func TestRenderOverviewNil(t *testing.T) {
	out := renderOverview(nil, 80, 24, 0)
	if out == "" {
		t.Error("nil result should return non-empty string")
	}
}

func TestRenderMCP(t *testing.T) {
	out := renderMCP(sampleResult(), 80, 24, 0, 0, 0)
	if !strings.Contains(out, "filesystem") {
		t.Error("mcp view should contain server name")
	}
}

func TestRenderMCPEmpty(t *testing.T) {
	out := renderMCP(&model.ScanResult{}, 80, 24, 0, 0, 0)
	if out == "" {
		t.Error("empty mcp should return non-empty string")
	}
}

func TestRenderSkills(t *testing.T) {
	out := renderSkills(sampleResult(), 80, 200, 0, 0, 0)
	if !strings.Contains(out, "my-skill") {
		t.Error("skills view should contain skill name")
	}
	if !strings.Contains(out, "broken") {
		t.Error("skills view should contain invalid skill")
	}
}

func TestRenderSkillsEmpty(t *testing.T) {
	out := renderSkills(&model.ScanResult{}, 80, 24, 0, 0, 0)
	if out == "" {
		t.Error("empty skills should return non-empty string")
	}
}

func TestRenderSecurity(t *testing.T) {
	out := renderSecurity(sampleResult(), 80, 24, 0)
	if !strings.Contains(out, "CRITICAL") {
		t.Error("security view should contain CRITICAL")
	}
	if !strings.Contains(out, "WARNING") {
		t.Error("security view should contain WARNING")
	}
}

func TestRenderSecurityEmpty(t *testing.T) {
	out := renderSecurity(&model.ScanResult{}, 80, 24, 0)
	if out == "" {
		t.Error("empty security should return non-empty string")
	}
}

func TestRenderTabBar(t *testing.T) {
	bar := ansi.Strip(renderTabBar(0, 120))
	if !strings.Contains(bar, "Overview") {
		t.Error("tab bar should contain Overview")
	}
}

func TestNewApp(t *testing.T) {
	app := NewApp(sampleResult())
	if app == nil {
		t.Fatal("NewApp should return non-nil")
	}
}

func TestAppInit(t *testing.T) {
	app := NewApp(sampleResult())
	cmd := app.Init()
	if cmd != nil {
		t.Error("Init should return nil cmd")
	}
}

func TestAppUpdateWindowSize(t *testing.T) {
	app := *NewApp(sampleResult())
	m, _ := app.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	a := m.(App)
	if a.width != 120 || a.height != 40 {
		t.Errorf("width=%d height=%d, want 120x40", a.width, a.height)
	}
}

func TestAppUpdateTabNavigation(t *testing.T) {
	app := *NewApp(sampleResult())
	m, _ := app.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	app = m.(App)

	m, _ = app.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	app = m.(App)
	if app.activeTab != 1 {
		t.Errorf("activeTab = %d, want 1 after tab", app.activeTab)
	}

	m, _ = app.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	app = m.(App)
	if app.activeTab != 0 {
		t.Errorf("activeTab = %d, want 0 after shift+tab", app.activeTab)
	}
}

func TestAppUpdateQuit(t *testing.T) {
	app := *NewApp(sampleResult())
	_, cmd := app.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if cmd == nil {
		t.Error("q key should return a quit cmd")
	}
}

func TestAppViewLoading(t *testing.T) {
	app := *NewApp(sampleResult())
	out := app.render()
	if out != "Loading..." {
		t.Errorf("View with zero width should return 'Loading...', got %q", out)
	}
}

func TestAppViewWithSize(t *testing.T) {
	app := *NewApp(sampleResult())
	m, _ := app.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	app = m.(App)
	out := ansi.Strip(app.render())
	if !strings.Contains(out, "Overview") {
		t.Error("View should contain tab names")
	}
}

func TestRenderActiveTabAllTabs(t *testing.T) {
	app := *NewApp(sampleResult())
	for i := 0; i < len(tabs); i++ {
		app.activeTab = i
		out := app.renderActiveTab(80, 24)
		if out == "" {
			t.Errorf("tab %d returned empty string", i)
		}
	}
	app.activeTab = 99
	out := app.renderActiveTab(80, 24)
	if out != "" {
		t.Errorf("unknown tab should return empty string, got %q", out)
	}
}

func TestAppUpdateExportKey(t *testing.T) {
	app := *NewApp(sampleResult())
	_, cmd := app.Update(tea.KeyPressMsg{Code: 'e', Text: "e"})
	if cmd != nil {
		t.Error("e key should return nil cmd")
	}
}

func TestAppUpdateRescanKey(t *testing.T) {
	app := *NewApp(sampleResult())
	_, cmd := app.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	if cmd != nil {
		t.Error("r key should return nil cmd")
	}
}

func TestEscLeavesDetailPane(t *testing.T) {
	app := *NewApp(sampleResult())
	app.activeTab, app.skillsFocus = 2, 1
	m, _ := app.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	if m.(App).skillsFocus != 0 {
		t.Error("esc should return focus to the list")
	}
}

func TestSecurityScrollsAndSortsBySeverity(t *testing.T) {
	r := &model.ScanResult{}
	for i := range 40 {
		r.Findings = append(r.Findings, model.Finding{Severity: model.SeverityWarning, Description: fmt.Sprintf("warn-%d.", i), Path: strings.Repeat("/long", 40)})
	}
	r.Findings = append(r.Findings, model.Finding{Severity: model.SeverityCritical, Description: "crit"})

	top := renderSecurity(r, 80, 20, 0)
	if !strings.Contains(top, "crit") {
		t.Error("critical findings should come first")
	}
	if got := lipgloss.Height(top); got > 20 {
		t.Errorf("height = %d, want <= 20", got)
	}
	if !strings.Contains(renderSecurity(r, 80, 20, 1000), "warn-39.") {
		t.Error("last finding should be reachable by scrolling")
	}
}

func TestDetailPaneWrapsOnCharacters(t *testing.T) {
	out := buildMCPRightPane(model.MCPServer{Name: "x", Command: strings.Repeat("aéí", 40)}, 31, 30, 0)
	if !utf8.ValidString(out) {
		t.Error("wrapping split a multi-byte character")
	}
}

func TestPanesFitTerminalWidth(t *testing.T) {
	app := *NewApp(sampleResult())
	for i := range tabs {
		app.activeTab = i
		if got := lipgloss.Width(app.renderActiveTab(100, 24)); got > 100 {
			t.Errorf("tab %d is %d columns wide, want <= 100", i, got)
		}
	}
	if got := lipgloss.Height(renderMCP(sampleResult(), 100, 24, 0, 0, 0)); got != 24 {
		t.Errorf("MCP pane height = %d, want 24", got)
	}
}
