package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/skromesch/agent-audit/internal/model"
	"github.com/skromesch/agent-audit/internal/report"
	"github.com/skromesch/agent-audit/internal/scanner"
	"github.com/skromesch/agent-audit/internal/tui"
)

func main() {
	var (
		versionFlag = flag.Bool("version", false, "print version and exit")
		jsonOut     = flag.Bool("json", false, "write report.json and exit")
		markdownOut = flag.Bool("markdown", false, "write report.md and exit")
		htmlOut     = flag.Bool("html", false, "write report.html and exit")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: agent-audit [flags] [path]\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *versionFlag {
		fmt.Println("agent-audit " + tui.BuildVersion())
		return
	}

	root := "."
	if flag.NArg() > 0 {
		root = flag.Arg(0)
	}

	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "error: %q is not a directory\n", root)
		os.Exit(1)
	}

	orch := scanner.NewOrchestrator([]scanner.Scanner{
		scanner.NewClaudeScanner(),
		scanner.NewCodexScanner(),
		scanner.NewCursorScanner(),
		scanner.NewContinueScanner(),
		scanner.NewAiderScanner(),
		scanner.NewMCPScanner(),
		scanner.NewSkillsScanner(),
		scanner.NewOpenCodeScanner(),
		scanner.NewPiScanner(),
		scanner.NewGeminiScanner(),
	})

	result, err := orch.Run(context.Background(), root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		os.Exit(1)
	}

	switch {
	case *jsonOut:
		writeReport("report.json", result, report.WriteJSON)
		return
	case *markdownOut:
		writeReport("report.md", result, report.WriteMarkdown)
		return
	case *htmlOut:
		writeReport("report.html", result, report.WriteHTML)
		return
	}

	// Default: TUI mode
	if err := tui.Run(result); err != nil {
		fmt.Fprintf(os.Stderr, "tui error: %v\n", err)
		os.Exit(1)
	}
}

func writeReport(name string, result *model.ScanResult, write func(*model.ScanResult, io.Writer) error) {
	f, err := os.Create(name)
	if err == nil {
		err = errors.Join(write(result, f), f.Close())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(name + " written")
}
