package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/ruleatlas/gen/internal/verify"
)

func runVerify(args []string) error {
	fs := newFlagSet("verify")
	outDir := fs.String("out", "../rules-out", "artifact directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if stat, err := os.Stat(*outDir); err != nil || !stat.IsDir() {
		return fmt.Errorf("artifact directory %q not found", *outDir)
	}

	platforms := []string{"surge", "clash", "loon", "qx", "adguard", "singbox"}
	type fileCheck struct {
		path   string
		rules  int
		issues []string
	}
	var checks []fileCheck
	hardFailure := false

	for _, platform := range platforms {
		root := filepath.Join(*outDir, platform)
		entries, err := os.ReadDir(root)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		for _, setEntry := range entries {
			if !setEntry.IsDir() {
				continue
			}
			setDir := filepath.Join(root, setEntry.Name())
			files, err := os.ReadDir(setDir)
			if err != nil {
				return err
			}
			sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
			for _, file := range files {
				if file.IsDir() || strings.EqualFold(file.Name(), "README.md") {
					continue
				}
				path := filepath.Join(setDir, file.Name())
				kind := artifactKindForVerify(platform, file.Name())
				content, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				rules, err := verify.ParseEntries(kind, content)
				check := fileCheck{path: path, rules: len(rules)}
				if err != nil {
					check.issues = append(check.issues, err.Error())
					hardFailure = true
				}
				if !isBinaryArtifact(content) {
					check.issues = append(check.issues, formatIssues(content)...)
					if total, ok := headerTotal(content); ok && total != len(rules) {
						check.issues = append(check.issues, fmt.Sprintf("header TOTAL=%d but parsed %d rules", total, len(rules)))
						hardFailure = true
					}
				}
				checks = append(checks, check)
			}
		}
	}

	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "FILE\tRULES\tSTATUS")
	for _, check := range checks {
		status := "ok"
		if len(check.issues) > 0 {
			status = "FAIL: " + strings.Join(check.issues, "; ")
		}
		rel, err := filepath.Rel(*outDir, check.path)
		if err != nil {
			rel = check.path
		}
		fmt.Fprintf(w, "%s\t%d\t%s\n", rel, check.rules, status)
	}
	w.Flush()
	if len(checks) == 0 {
		return fmt.Errorf("no artifacts found in %s", *outDir)
	}
	if hardFailure {
		return fmt.Errorf("artifact verification failed")
	}
	return nil
}

func artifactKindForVerify(platform, name string) string {
	switch platform {
	case "surge":
		if strings.HasSuffix(name, "_Domain.list") {
			return "surge-domain"
		}
		return "surge"
	case "quantumultx", "qx":
		return "qx"
	case "singbox":
		if strings.HasSuffix(name, ".srs") {
			return "singbox-srs"
		}
		return "singbox"
	default:
		return platform
	}
}

// isBinaryArtifact reports whether the file is a compiled sing-box rule-set.
func isBinaryArtifact(content []byte) bool {
	return bytes.HasPrefix(content, []byte("SRS"))
}

func headerTotal(content []byte) (int, bool) {
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		line = strings.TrimPrefix(line, "#")
		line = strings.TrimPrefix(line, "!")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "TOTAL:") {
			value := strings.TrimSpace(strings.TrimPrefix(line, "TOTAL:"))
			n, err := strconv.Atoi(value)
			if err != nil {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}

func formatIssues(content []byte) []string {
	var issues []string
	if bytes.HasPrefix(content, []byte("\ufeff")) {
		issues = append(issues, "UTF-8 BOM present")
	}
	if len(content) == 0 || content[len(content)-1] != '\n' {
		issues = append(issues, "file does not end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	for i, line := range lines {
		if strings.TrimRight(line, " \t") != line {
			issues = append(issues, fmt.Sprintf("trailing whitespace on line %d", i+1))
			break
		}
	}
	return issues
}
