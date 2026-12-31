package rules_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/skromesch/agent-audit/internal/model"
	"github.com/skromesch/agent-audit/internal/rules"
)

func TestScanForSecrets(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		wantHits int
		wantSev  model.Severity
	}{
		{
			name:     "openai key",
			content:  `OPENAI_API_KEY=sk-proj-abc123def456ghi789jkl`,
			wantHits: 1,
			wantSev:  model.SeverityCritical,
		},
		{
			name:     "anthropic key",
			content:  `ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnop`,
			wantHits: 1,
			wantSev:  model.SeverityCritical,
		},
		{
			name:     "google api key",
			content:  `"apiKey": "AIzaSyA1234567890abcdefghijklmnopqrstuv"`,
			wantHits: 1,
			wantSev:  model.SeverityCritical,
		},
		{
			name:     "github fine-grained token",
			content:  `token: github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTU`,
			wantHits: 1,
			wantSev:  model.SeverityCritical,
		},
		{
			name:     "bearer header",
			content:  `"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz123456"`,
			wantHits: 1,
			wantSev:  model.SeverityCritical,
		},
		{
			name:     "github token",
			content:  `GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz123456`,
			wantHits: 1,
			wantSev:  model.SeverityCritical,
		},
		{
			name:     "no secrets",
			content:  `model = "gpt-4"`,
			wantHits: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := rules.ScanForSecrets("config.json", tt.content)
			if len(findings) != tt.wantHits {
				t.Errorf("got %d findings, want %d", len(findings), tt.wantHits)
			}
			if tt.wantHits > 0 && findings[0].Severity != tt.wantSev {
				t.Errorf("severity = %s, want %s", findings[0].Severity, tt.wantSev)
			}
		})
	}
}

func TestMaskSecret(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"sk-proj-abc123def456", "sk-************f456"},
		{"abcdefg", "************"},
		{"ab", "************"},
		{"", "************"},
	}
	for _, c := range cases {
		if got := rules.MaskSecret(c.in); got != c.want {
			t.Errorf("MaskSecret(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestScanForSecretsByValue(t *testing.T) {
	tests := []struct {
		content string
		want    int
	}{
		{`{"anthropic":{"type":"api","key":"sk-ant-api03-abcdefghijklmnop"}}`, 1},
		{`{"apiKey": "abcdefghijklmnop1234"}`, 1},
		{`{"apiKey": "ANTHROPIC_API_KEY"}`, 0},
		{`see task-management-guidelines-for-teams`, 0},
	}
	for _, tt := range tests {
		if got := len(rules.ScanForSecrets("f", tt.content)); got != tt.want {
			t.Errorf("%s: got %d findings, want %d", tt.content, got, tt.want)
		}
	}
}

func TestRedact(t *testing.T) {
	const secret = "FAKEsecretFAKEsecret42"
	for _, in := range []string{
		"run --api-key " + secret,
		"run --token=" + secret,
		"MY_TOKEN=" + secret + " run",
		"https://h/mcp?api_key=" + secret + "&x=1",
		"https://h/mcp?apiKey=" + secret,
		"postgres://user:" + secret + "@host/db",
		"X-Api-Key: " + secret,
	} {
		if got := rules.Redact(in); strings.Contains(got, secret) {
			t.Errorf("Redact(%q) = %q", in, got)
		}
	}
	for _, in := range []string{
		"npx -y @scope/pkg", "--max-tokens 1000", "--token ${TOKEN}", "--token=$TOKEN",
		"https://host:8080/path@v2", "--key /etc/ssl/key.pem",
	} {
		if got := rules.Redact(in); got != in {
			t.Errorf("Redact(%q) = %q, want unchanged", in, got)
		}
	}
	got := rules.RedactArgs([]string{"--password", "hunter2", "--token", "--verbose"})
	if want := []string{"--password", "************", "--token", "--verbose"}; !slices.Equal(got, want) {
		t.Errorf("RedactArgs = %v, want %v", got, want)
	}
}
