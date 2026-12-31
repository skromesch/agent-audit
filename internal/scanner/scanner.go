package scanner

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/skromesch/agent-audit/internal/model"
)

// Scanner discovers agent configuration in a directory tree.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, root string) (*ScannerResult, error)
}

// ScannerResult is the output of a single scanner run.
type ScannerResult struct {
	Agent      *model.AgentConfig
	MCPServers []model.MCPServer
	Skills     []model.Skill
	Findings   []model.Finding
	Files      []string
}

// Orchestrator runs multiple scanners concurrently.
type Orchestrator struct {
	scanners []Scanner
}

func NewOrchestrator(scanners []Scanner) *Orchestrator {
	return &Orchestrator{scanners: scanners}
}

func (o *Orchestrator) Run(ctx context.Context, root string) (*model.ScanResult, error) {
	result := &model.ScanResult{
		Root:      root,
		ScannedAt: time.Now(),
	}

	type outcome struct {
		r   *ScannerResult
		err error
	}

	// Indexed by scanner so the merged order is the same on every run.
	outcomes := make([]outcome, len(o.scanners))
	var wg sync.WaitGroup

	for i, s := range o.scanners {
		wg.Add(1)
		go func(i int, s Scanner) {
			defer wg.Done()
			r, err := s.Scan(ctx, root)
			outcomes[i] = outcome{r, err}
		}(i, s)
	}

	wg.Wait()

	// Several scanners read the same file (e.g. .mcp.json), so findings and
	// files can repeat.
	seen := map[string]bool{}
	for _, out := range outcomes {
		if out.err != nil {
			continue // non-fatal: one scanner failure doesn't abort the scan
		}
		r := out.r
		if r.Agent != nil {
			result.Agents = append(result.Agents, *r.Agent)
		}
		result.MCPServers = append(result.MCPServers, r.MCPServers...)
		result.Skills = append(result.Skills, r.Skills...)
		for _, f := range r.Findings {
			if f.Scope == "" {
				f.Scope = scopeForPath(f.Path, root)
			}
			key := fmt.Sprint(f.Path, "\x00", f.Description, "\x00", f.Details)
			if !seen[key] {
				seen[key] = true
				result.Findings = append(result.Findings, f)
			}
		}
		for _, path := range r.Files {
			if !slices.Contains(result.ConfigFiles, path) {
				result.ConfigFiles = append(result.ConfigFiles, path)
			}
		}
	}

	return result, nil
}
