// Package compose expands rule-set definitions into raw upstream rule data.
// A child set contributes its upstream sources (with its own include/exclude
// applied), never its rendered artifacts.
package compose

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ruleatlas/gen/internal/config"
	"github.com/ruleatlas/gen/internal/fetch"
	"github.com/ruleatlas/gen/internal/ir"
	"github.com/ruleatlas/gen/internal/normalize"
	"github.com/ruleatlas/gen/internal/parse"
)

// Builder resolves definitions to rule sets.
type Builder struct {
	reg       *config.Registry
	fetcher   *fetch.Fetcher
	ownDir    string
	ownFiles  map[string]string
	vendorDir string
	commits   map[string]string
	warn      func(string)
	results   map[string]fetch.Result
	resolved  map[string]*ir.RuleSet
	stack     []string
}

// New creates a Builder. fetcher may be nil when only local data is used.
func New(reg *config.Registry, fetcher *fetch.Fetcher, ownDir, vendorDir string, warn func(string)) *Builder {
	if warn == nil {
		warn = func(string) {}
	}
	return &Builder{
		reg:       reg,
		fetcher:   fetcher,
		ownDir:    ownDir,
		ownFiles:  indexOwnFiles(ownDir),
		vendorDir: vendorDir,
		commits:   make(map[string]string),
		warn:      warn,
		results:   make(map[string]fetch.Result),
		resolved:  make(map[string]*ir.RuleSet),
	}
}

func indexOwnFiles(dir string) map[string]string {
	out := make(map[string]string)
	if dir == "" {
		return out
	}
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(entry.Name()), ".list") {
			return nil
		}
		name := strings.TrimSuffix(entry.Name(), ".list")
		if _, exists := out[name]; !exists {
			out[name] = path
		}
		return nil
	})
	return out
}

// Prefetch downloads every source reachable from roots. It also detects cycles
// and missing references early.
func (b *Builder) Prefetch(ctx context.Context, roots []string) error {
	seen := make(map[string]struct{})
	var urls []string
	for _, root := range roots {
		names, err := b.closure(root, nil)
		if err != nil {
			return err
		}
		for _, name := range names {
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			def, ok := b.reg.Get(name)
			if !ok {
				return fmt.Errorf("set %q is not defined", name)
			}
			for _, src := range def.Sources {
				if _, ok := b.localSource(src); ok {
					continue
				}
				urls = append(urls, src.RawURL())
			}
		}
	}
	if len(urls) == 0 || b.fetcher == nil {
		return nil
	}
	b.results = b.fetcher.FetchAll(ctx, urls)
	return nil
}

// Resolve returns the fully expanded upstream data for name (without suffix
// convergence; callers apply that at the final stage).
func (b *Builder) Resolve(ctx context.Context, name string) (*ir.RuleSet, error) {
	if set, ok := b.resolved[name]; ok {
		return set, nil
	}
	for i, active := range b.stack {
		if active == name {
			path := append(append([]string{}, b.stack[i:]...), name)
			return nil, fmt.Errorf("include cycle: %s", strings.Join(path, " -> "))
		}
	}
	def, ok := b.reg.Get(name)
	if !ok {
		return nil, fmt.Errorf("set %q is not defined", name)
	}
	b.stack = append(b.stack, name)
	defer func() { b.stack = b.stack[:len(b.stack)-1] }()

	result := ir.New(name)
	if err := b.addOwn(result, def); err != nil {
		return nil, err
	}
	for _, src := range def.Sources {
		if err := b.addSource(ctx, result, def, src); err != nil {
			return nil, err
		}
	}
	for _, child := range def.Include {
		set, err := b.Resolve(ctx, child)
		if err != nil {
			return nil, err
		}
		result.Merge(set)
	}
	if len(def.Exclude) > 0 {
		excluded := ir.New(name + "-exclude")
		for _, child := range def.Exclude {
			set, err := b.Resolve(ctx, child)
			if err != nil {
				return nil, err
			}
			excluded.Merge(set)
		}
		result.Difference(excluded)
	}
	b.resolved[name] = result
	return result, nil
}

func (b *Builder) addOwn(result *ir.RuleSet, def *config.Definition) error {
	path, ok := b.ownFiles[def.Name]
	if !ok {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	origin := "rules/" + filepath.Base(path)
	if rel, err := filepath.Rel(b.ownDir, path); err == nil {
		origin = "rules/" + filepath.ToSlash(rel)
	}
	parsed := parse.ParseSurge(string(data))
	b.appendItems(result, def.Name, origin, parsed)
	return nil
}

func (b *Builder) addSource(ctx context.Context, result *ir.RuleSet, def *config.Definition, src config.Source) error {
	if path, ok := b.localSource(src); ok {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("set %s: read %s: %w", def.Name, path, err)
		}
		b.checkPin(def, src, data)
		origin := "vendor/" + src.Repo + "/" + src.Path
		if commit := b.repoCommit(src.Repo); commit != "" {
			origin = "vendor/" + src.Repo + "@" + commit + "/" + src.Path
		}
		parsed, err := parse.Parse(src.Type, string(data))
		if err != nil {
			return fmt.Errorf("set %s: %w", def.Name, err)
		}
		b.appendItems(result, def.Name, origin, parsed)
		return nil
	}

	url := src.RawURL()
	res, ok := b.results[url]
	if !ok {
		if b.fetcher == nil {
			return fmt.Errorf("set %s: no fetcher configured for %s", def.Name, url)
		}
		res = b.fetcher.Fetch(ctx, url)
		b.results[url] = res
	}
	if res.Err != nil {
		return fmt.Errorf("set %s: fetch %s: %w", def.Name, url, res.Err)
	}
	if res.Stale {
		b.warn(fmt.Sprintf("set %s: using stale cache for %s", def.Name, url))
	}
	b.checkPin(def, src, res.Content)

	parsed, err := parse.Parse(src.Type, string(res.Content))
	if err != nil {
		return fmt.Errorf("set %s: %w", def.Name, err)
	}
	b.appendItems(result, def.Name, url, parsed)
	return nil
}

func (b *Builder) appendItems(result *ir.RuleSet, setName, origin string, parsed parse.Result) {
	dropped := 0
	for _, item := range parsed.Items {
		rule, ok := normalize.Rule(item.Rule)
		if !ok {
			dropped++
			continue
		}
		result.Add(rule, ir.Origin{Source: origin, Line: item.Line})
	}
	if dropped > 0 {
		b.warn(fmt.Sprintf("set %s: %s: %d rules dropped during normalization", setName, origin, dropped))
	}
	for _, warning := range parsed.Warnings {
		b.warn(fmt.Sprintf("set %s: %s: %s", setName, origin, warning))
	}
	if parsed.Skipped > 0 {
		b.warn(fmt.Sprintf("set %s: %s: %d lines skipped", setName, origin, parsed.Skipped))
	}
}

// localSource resolves a submodule file for a source, if present and non-empty.
func (b *Builder) localSource(src config.Source) (string, bool) {
	if b.vendorDir == "" {
		return "", false
	}
	path := src.VendorPath(b.vendorDir)
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return "", false
	}
	return path, true
}

func (b *Builder) repoCommit(repo string) string {
	if commit, ok := b.commits[repo]; ok {
		return commit
	}
	dir := filepath.Join(b.vendorDir, filepath.FromSlash(repo))
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--short", "HEAD").Output()
	commit := ""
	if err == nil {
		commit = strings.TrimSpace(string(out))
	}
	b.commits[repo] = commit
	return commit
}

func (b *Builder) checkPin(def *config.Definition, src config.Source, content []byte) {
	if def.Pin == "" {
		return
	}
	want := strings.TrimPrefix(def.Pin, "sha256:")
	sum := sha256.Sum256(content)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(want, got) {
		b.warn(fmt.Sprintf("set %s: pin mismatch for %s (pinned %s, got %s)", def.Name, src.RawURL(), want, got))
	}
}

func (b *Builder) closure(name string, path []string) ([]string, error) {
	for i, active := range path {
		if active == name {
			cycle := append(append([]string{}, path[i:]...), name)
			return nil, fmt.Errorf("include cycle: %s", strings.Join(cycle, " -> "))
		}
	}
	def, ok := b.reg.Get(name)
	if !ok {
		return nil, fmt.Errorf("set %q is not defined", name)
	}
	path = append(path, name)
	names := []string{name}
	for _, child := range append(append([]string{}, def.Include...), def.Exclude...) {
		childNames, err := b.closure(child, path)
		if err != nil {
			return nil, err
		}
		names = append(names, childNames...)
	}
	return names, nil
}
