package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ruleatlas/gen/internal/config"
	"github.com/ruleatlas/gen/internal/fetch"
)

func runCheckSources(args []string) error {
	fs := newFlagSet("check-sources")
	var (
		rulesDir      = fs.String("rules-dir", ".", "data repository root")
		cacheDir      = fs.String("cache", "", "source cache directory")
		workers       = fs.Int("workers", 16, "concurrent downloads")
		timeout       = fs.Duration("timeout", 30*time.Second, "per-request timeout")
		failThreshold = fs.Float64("fail-threshold", 0.05, "maximum acceptable failure ratio")
		ttl           = fs.Duration("cache-ttl", 0, "cache TTL (0 forces refresh)")
		remote        = fs.Bool("remote", false, "check upstream URLs instead of local submodule files")
		vendorDir     = fs.String("vendor", "", "submodule vendor directory")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cacheDir == "" {
		*cacheDir = filepath.Join(*rulesDir, ".cache")
	}
	if *vendorDir == "" {
		*vendorDir = filepath.Join(*rulesDir, "vendor")
	}

	sourceDefs, err := config.LoadDir(filepath.Join(*rulesDir, "sources"))
	if err != nil {
		return err
	}
	setDefs, err := config.LoadDir(filepath.Join(*rulesDir, "sets"))
	if err != nil {
		return err
	}
	registry, err := config.NewRegistry(sourceDefs, setDefs)
	if err != nil {
		return err
	}

	var defs []*config.Definition
	var urls []string
	for _, name := range registry.Names() {
		def, _ := registry.Get(name)
		if len(def.Sources) == 0 {
			continue
		}
		defs = append(defs, def)
		if *remote {
			for _, src := range def.Sources {
				urls = append(urls, src.RawURL())
			}
		}
	}
	results := map[string]fetch.Result{}
	if *remote {
		fetcher := fetch.New(fetch.Options{
			CacheDir: *cacheDir,
			TTL:      *ttl,
			Workers:  *workers,
			Timeout:  *timeout,
		})
		results = fetcher.FetchAll(context.Background(), urls)
	}
	now := time.Now()

	type failure struct {
		set    string
		url    string
		reason string
	}
	var failures []failure
	total, failed := 0, 0

	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSOURCES\tOK\tFAIL\tSTALE\tPIN")
	for _, def := range defs {
		ok, fail := 0, 0
		anyContent := false
		anyPinMatch := false
		for _, src := range def.Sources {
			total++
			var content []byte
			var checkErr error
			label := src.RawURL()
			if *remote {
				res := results[label]
				if res.OK() && !res.Stale {
					content = res.Content
				} else {
					switch {
					case res.Stale:
						checkErr = fmt.Errorf("network failed, stale cache used")
					case res.Err != nil:
						checkErr = res.Err
					case res.Status != 0:
						checkErr = fmt.Errorf("http %d", res.Status)
					default:
						checkErr = fmt.Errorf("unknown failure")
					}
				}
			} else {
				label = src.VendorPath(*vendorDir)
				content, checkErr = os.ReadFile(label)
				if checkErr == nil && len(content) == 0 {
					checkErr = fmt.Errorf("empty local file")
				}
			}
			if checkErr == nil {
				ok++
				anyContent = true
			} else {
				fail++
				failed++
				failures = append(failures, failure{set: def.Name, url: label, reason: checkErr.Error()})
			}
			if pinMatches(def.Pin, content) {
				anyPinMatch = true
			}
		}
		stale := 0
		if verified, okDate := def.VerifiedDate(); okDate && now.Sub(verified) > 90*24*time.Hour {
			stale = 1
		}
		pin := "n/a"
		if def.Pin != "" {
			switch {
			case !anyContent:
				pin = "n/a"
			case anyPinMatch:
				pin = "ok"
			default:
				pin = "MISMATCH"
			}
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%s\n", def.Name, len(def.Sources), ok, fail, stale, pin)
	}
	w.Flush()

	sort.Slice(failures, func(i, j int) bool {
		if failures[i].set != failures[j].set {
			return failures[i].set < failures[j].set
		}
		return failures[i].url < failures[j].url
	})
	for _, f := range failures {
		fmt.Fprintf(os.Stderr, "FAIL\t%s\t%s\t%s\n", f.set, f.reason, f.url)
	}

	ratio := 0.0
	if total > 0 {
		ratio = float64(failed) / float64(total)
	}
	mode := "local"
	if *remote {
		mode = "remote"
	}
	fmt.Fprintf(os.Stdout, "\nsources=%d failed=%d ratio=%.2f%% threshold=%.2f%% mode=%s\n",
		total, failed, ratio*100, *failThreshold*100, mode)
	if ratio > *failThreshold {
		return fmt.Errorf("source failure ratio %.2f%% exceeds threshold %.2f%%", ratio*100, *failThreshold*100)
	}
	return nil
}

func pinMatches(pin string, content []byte) bool {
	if pin == "" || len(content) == 0 {
		return false
	}
	want := strings.TrimPrefix(pin, "sha256:")
	sum := sha256.Sum256(content)
	return strings.EqualFold(want, hex.EncodeToString(sum[:]))
}
