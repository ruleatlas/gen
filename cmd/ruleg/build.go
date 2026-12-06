package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/ruleatlas/gen/internal/build"
	"github.com/ruleatlas/gen/internal/readme"
)

func runBuild(args []string) error {
	fs := newFlagSet("build")
	var (
		rulesDir  = fs.String("rules-dir", ".", "data repository root")
		outDir    = fs.String("out", "", "output repository")
		dryRun    = fs.Bool("dry-run", false, "do not write files")
		author    = fs.String("author", "ruleatlas", "header author")
		repoURL   = fs.String("repo-url", "https://github.com/ruleatlas/rules", "header repository URL")
		policy    = fs.String("policy", "Proxy", "Quantumult X policy column")
		baseURL   = fs.String("base-url", readme.DefaultBaseURL, "artifact base URL used in generated README files")
		cacheDir  = fs.String("cache", "", "source cache directory")
		vendorDir = fs.String("vendor", "", "submodule vendor directory")
		cacheTTL  = fs.Duration("cache-ttl", 6*time.Hour, "source cache TTL")
		workers   = fs.Int("workers", 16, "concurrent downloads")
		nowFlag   = fs.String("now", "", "fixed RFC3339 timestamp")
		platforms stringList
		sets      stringList
	)
	fs.Var(&platforms, "platform", "platform (repeatable)")
	fs.Var(&sets, "set", "set name (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return err
	}

	builder, err := build.New(build.Options{
		RulesDir:  *rulesDir,
		OutDir:    *outDir,
		CacheDir:  *cacheDir,
		VendorDir: *vendorDir,
		Platforms: platforms,
		Sets:      sets,
		DryRun:    *dryRun,
		Author:    *author,
		RepoURL:   *repoURL,
		Policy:    *policy,
		BaseURL:   *baseURL,
		Workers:   *workers,
		CacheTTL:  *cacheTTL,
		Now:       now,
	})
	if err != nil {
		return err
	}
	report, err := builder.Build(context.Background(), sets)
	if err != nil {
		return err
	}
	printBuildReport(report, *dryRun)
	return nil
}

func parseNow(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --now: %w", err)
	}
	return t, nil
}

func printBuildReport(report *build.Report, dryRun bool) {
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SET\tRAW\tFINAL\tDOMAIN-DROPPED\tSUFFIX-DROPPED\tFILES\tSKIPPED\tKEPT-OLD")
	for _, set := range report.Sets {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n",
			set.Name, set.RawEntries, set.FinalEntries,
			set.DomainDropped, set.SuffixDropped, len(set.Files), set.Skipped, len(set.KeptOld))
	}
	w.Flush()

	if len(report.Dropped) > 0 {
		counts := make(map[string]int)
		for _, d := range report.Dropped {
			key := d.Platform + " " + d.Rule.Type.String()
			counts[key]++
		}
		keys := make([]string, 0, len(counts))
		for key := range counts {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		fmt.Fprintln(os.Stdout, "dropped (unsupported by platform):")
		for _, key := range keys {
			fmt.Fprintf(os.Stdout, "  %-28s %d\n", key, counts[key])
		}
	}
	if dryRun {
		fmt.Fprintln(os.Stdout, "dry run: no files written")
	}
	for _, warning := range report.Warnings {
		fmt.Fprintln(os.Stderr, "warn:", warning)
	}
}
