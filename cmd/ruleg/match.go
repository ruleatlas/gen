package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"

	"github.com/ruleatlas/gen/internal/match"
)

func runMatch(args []string) error {
	fs := newFlagSet("match")
	var (
		configPath = fs.String("config", "-", "Surge config or reference list to audit (- for stdin)")
		outDir     = fs.String("out", "../rules-out", "artifact directory")
		platform   = fs.String("platform", "surge", "artifact platform")
		jsonOut    = fs.Bool("json", false, "emit JSON")
		strict     = fs.Bool("strict", false, "fail on warnings (unpaired rule sets)")
		emit       = fs.Bool("emit", false, "print a recommended Surge [Rule] snippet")
		policy     = fs.String("policy", "Proxy", "default policy for emitted rules")
		baseURL    = fs.String("base-url", match.DefaultBaseURL, "artifact base URL for emitted rules")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	data, err := readMatchInput(*configPath)
	if err != nil {
		return err
	}
	refs, err := parseMatchRefs(data)
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		return fmt.Errorf("no rule-set references found in %s", describeInput(*configPath))
	}

	index, err := match.LoadIndex(*outDir, *platform)
	if err != nil {
		return err
	}
	results := index.ResolveAll(refs)
	snippet := ""
	if *emit {
		snippet = index.Snippet(results, *baseURL, *policy)
	}

	if *jsonOut {
		if err := printMatchJSON(*platform, results, snippet); err != nil {
			return err
		}
		return matchFailure(results, *strict)
	}
	printMatchTable(results)
	if snippet != "" {
		fmt.Println()
		fmt.Print(snippet)
	}
	return matchFailure(results, *strict)
}

func readMatchInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func describeInput(path string) string {
	if path == "-" {
		return "stdin"
	}
	return path
}

func parseMatchRefs(data []byte) ([]match.Ref, error) {
	if match.LooksLikeConfig(data) {
		return match.ParseConfig(bytes.NewReader(data))
	}
	return match.ParseList(bytes.NewReader(data))
}

func printMatchTable(results []match.Result) {
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "LINE\tTYPE\tREFERENCE\tSET\tFILE\tSTATUS\tNOTE")
	for _, res := range results {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			matchLine(res.Ref.Line), dashIfEmpty(res.Ref.Kind), res.Ref.Raw,
			dashIfEmpty(res.Set), dashIfEmpty(res.File), res.Status, res.Suggestion)
	}
	w.Flush()
	fmt.Printf("\nreferences=%d ok=%d missing-set=%d missing-file=%d invalid-usage=%d unpaired=%d external=%d\n",
		len(results),
		countStatus(results, match.StatusOK),
		countStatus(results, match.StatusMissingSet),
		countStatus(results, match.StatusMissingFile),
		countStatus(results, match.StatusInvalidUsage),
		countStatus(results, match.StatusUnpaired),
		countStatus(results, match.StatusExternal),
	)
}

func printMatchJSON(platform string, results []match.Result, snippet string) error {
	type item struct {
		Line       int    `json:"line,omitempty"`
		Kind       string `json:"kind,omitempty"`
		Reference  string `json:"reference"`
		Set        string `json:"set,omitempty"`
		File       string `json:"file,omitempty"`
		Status     string `json:"status"`
		Suggestion string `json:"suggestion,omitempty"`
	}
	report := struct {
		Platform string         `json:"platform"`
		Summary  map[string]int `json:"summary"`
		Results  []item         `json:"results"`
		Snippet  string         `json:"snippet,omitempty"`
	}{
		Platform: platform,
		Summary: map[string]int{
			string(match.StatusOK):           0,
			string(match.StatusMissingSet):   0,
			string(match.StatusMissingFile):  0,
			string(match.StatusInvalidUsage): 0,
			string(match.StatusUnpaired):     0,
			string(match.StatusExternal):     0,
		},
		Results: make([]item, 0, len(results)),
		Snippet: snippet,
	}
	for _, res := range results {
		report.Results = append(report.Results, item{
			Line: res.Ref.Line, Kind: res.Ref.Kind, Reference: res.Ref.Raw,
			Set: res.Set, File: res.File, Status: string(res.Status), Suggestion: res.Suggestion,
		})
		report.Summary[string(res.Status)]++
	}
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func matchFailure(results []match.Result, strict bool) error {
	failed := 0
	for _, res := range results {
		switch res.Status {
		case match.StatusMissingSet, match.StatusMissingFile, match.StatusInvalidUsage:
			failed++
		case match.StatusUnpaired:
			if strict {
				failed++
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d reference(s) failed", failed, len(results))
	}
	return nil
}

func countStatus(results []match.Result, status match.Status) int {
	n := 0
	for _, res := range results {
		if res.Status == status {
			n++
		}
	}
	return n
}

func matchLine(line int) string {
	if line <= 0 {
		return "-"
	}
	return strconv.Itoa(line)
}

func dashIfEmpty(value string) string {
	if value == "" {
		return "-"
	}
	return value
}
