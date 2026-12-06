// Package build orchestrates the full compile pipeline for one or more sets.
package build

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ruleatlas/gen/internal/compose"
	"github.com/ruleatlas/gen/internal/config"
	"github.com/ruleatlas/gen/internal/fetch"
	"github.com/ruleatlas/gen/internal/ir"
	"github.com/ruleatlas/gen/internal/normalize"
	"github.com/ruleatlas/gen/internal/readme"
	"github.com/ruleatlas/gen/internal/render"
	"github.com/ruleatlas/gen/internal/subsume"
	"github.com/ruleatlas/gen/internal/verify"
)

// Options configures a build.
type Options struct {
	RulesDir   string
	OwnDir     string
	VendorDir  string
	SourcesDir string
	SetsDir    string
	OutDir     string
	CacheDir   string
	Platforms  []string
	Sets       []string
	DryRun     bool
	Author     string
	RepoURL    string
	Policy     string
	BaseURL    string
	Workers    int
	CacheTTL   time.Duration
	Now        time.Time
}

func (o *Options) setDefaults() {
	if o.RulesDir == "" {
		o.RulesDir = "."
	}
	if o.OwnDir == "" {
		o.OwnDir = filepath.Join(o.RulesDir, "rules")
	}
	if o.VendorDir == "" {
		o.VendorDir = filepath.Join(o.RulesDir, "vendor")
	}
	if o.SourcesDir == "" {
		o.SourcesDir = filepath.Join(o.RulesDir, "sources")
	}
	if o.SetsDir == "" {
		o.SetsDir = filepath.Join(o.RulesDir, "sets")
	}
	if o.OutDir == "" {
		o.OutDir = filepath.Join(o.RulesDir, "..", "rules-out")
	}
	if o.CacheDir == "" {
		o.CacheDir = filepath.Join(o.RulesDir, ".cache")
	}
	if o.Workers <= 0 {
		o.Workers = 16
	}
	// CacheTTL is passed through verbatim: 0 means force refresh, matching
	// the fetch package. Callers that want the default set 6h explicitly.
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Author == "" {
		o.Author = "ruleatlas"
	}
	if o.RepoURL == "" {
		o.RepoURL = "https://github.com/ruleatlas/rules"
	}
	if o.Policy == "" {
		o.Policy = "Proxy"
	}
	if o.BaseURL == "" {
		o.BaseURL = readme.DefaultBaseURL
	}
}

// SetReport summarizes one built set.
type SetReport struct {
	Name          string
	RawEntries    int
	FinalEntries  int
	DomainDropped int
	SuffixDropped int
	Files         []string
	KeptOld       []string
	Skipped       int // header-only artifacts not emitted
}

// DroppedRule records a rule a platform could not express.
type DroppedRule struct {
	Platform string
	Rule     ir.Rule
}

// Report is the outcome of a build.
type Report struct {
	Sets     []SetReport
	Dropped  []DroppedRule
	Warnings []string
}

// Builder holds loaded configuration and caches across sets.
type Builder struct {
	opts      Options
	registry  *config.Registry
	fetcher   *fetch.Fetcher
	comp      *compose.Builder
	renderers []render.Renderer
	warnings  []string
}

// New loads configuration and prepares a builder.
func New(opts Options) (*Builder, error) {
	opts.setDefaults()
	sourceDefs, err := config.LoadDir(opts.SourcesDir)
	if err != nil {
		return nil, err
	}
	setDefs, err := config.LoadDir(opts.SetsDir)
	if err != nil {
		return nil, err
	}
	registry, err := config.NewRegistry(sourceDefs, setDefs)
	if err != nil {
		return nil, err
	}
	if err := addOwnDefinitions(registry, opts.OwnDir); err != nil {
		return nil, err
	}
	renderers, err := resolveRenderers(opts.Platforms)
	if err != nil {
		return nil, err
	}
	fetcher := fetch.New(fetch.Options{
		CacheDir: opts.CacheDir,
		TTL:      opts.CacheTTL,
		Workers:  opts.Workers,
	})
	b := &Builder{
		opts:      opts,
		registry:  registry,
		fetcher:   fetcher,
		renderers: renderers,
	}
	b.comp = compose.New(registry, fetcher, opts.OwnDir, opts.VendorDir, b.warn)
	return b, nil
}

func addOwnDefinitions(registry *config.Registry, ownDir string) error {
	if ownDir == "" {
		return nil
	}
	err := filepath.WalkDir(ownDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".list") {
			return nil
		}
		name := strings.TrimSuffix(entry.Name(), ".list")
		if _, ok := registry.Get(name); ok {
			return nil
		}
		return registry.Add(&config.Definition{Name: name, File: path})
	})
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func resolveRenderers(names []string) ([]render.Renderer, error) {
	if len(names) == 0 {
		return render.Platforms(), nil
	}
	var out []render.Renderer
	for _, name := range names {
		r, ok := render.Get(name)
		if !ok {
			return nil, fmt.Errorf("unknown platform %q", name)
		}
		out = append(out, r)
	}
	return out, nil
}

// Names returns every buildable set.
func (b *Builder) Names() []string { return b.registry.Names() }

// Definition returns the loaded definition for a set.
func (b *Builder) Definition(name string) (*config.Definition, bool) {
	return b.registry.Get(name)
}

func (b *Builder) warn(msg string) {
	b.warnings = append(b.warnings, msg)
}

// Prepare downloads all sources needed by targets and validates references.
func (b *Builder) Prepare(ctx context.Context, targets []string) error {
	return b.comp.Prefetch(ctx, targets)
}

// Resolve returns the composed data (raw) and the converged set (final).
func (b *Builder) Resolve(ctx context.Context, name string) (raw, final *ir.RuleSet, stats subsume.Stats, err error) {
	raw, err = b.comp.Resolve(ctx, name)
	if err != nil {
		return nil, nil, subsume.Stats{}, err
	}
	final, stats = subsume.Set(raw)
	final = normalize.MergeIPVariants(final)
	return raw, final, stats, nil
}

// Build compiles the requested sets. An empty target list builds every set.
func (b *Builder) Build(ctx context.Context, targets []string) (*Report, error) {
	if len(targets) == 0 {
		targets = b.Names()
	}
	sort.Strings(targets)
	for _, name := range targets {
		if _, ok := b.registry.Get(name); !ok {
			return nil, fmt.Errorf("set %q is not defined", name)
		}
	}
	if err := b.Prepare(ctx, targets); err != nil {
		return nil, err
	}

	// Phase 1: resolve every target. A source failure aborts before any file
	// is touched, so a bad upstream can never leave a half-updated output.
	type resolvedSet struct {
		raw   *ir.RuleSet
		final *ir.RuleSet
		stats subsume.Stats
	}
	resolved := make([]resolvedSet, 0, len(targets))
	for _, name := range targets {
		raw, final, stats, err := b.Resolve(ctx, name)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, resolvedSet{raw: raw, final: final, stats: stats})
	}

	// Phase 2: render and validate everything in memory.
	report := &Report{}
	setReports := make([]*SetReport, 0, len(resolved))
	var pending []pendingArtifact
	for _, rs := range resolved {
		sr := &SetReport{
			Name:          rs.final.Name,
			RawEntries:    rs.raw.Len(),
			FinalEntries:  rs.final.Len(),
			DomainDropped: rs.stats.DomainDropped,
			SuffixDropped: rs.stats.SuffixDropped,
		}
		setReports = append(setReports, sr)
		for _, platform := range b.renderers {
			artifacts, err := b.preparePlatform(rs.final, platform, sr, report)
			if err != nil {
				return nil, err
			}
			pending = append(pending, artifacts...)
		}
	}

	// Phase 3: write. Guards may keep the previous file for a given artifact.
	for _, art := range pending {
		if len(art.out.Rules) == 0 {
			// Header-only artifacts carry no rules; never emit them. If an
			// earlier build left content behind, the guards still decide:
			// a non-empty file becoming empty looks like data loss, so it is
			// preserved; otherwise the stale empty artifact is removed.
			if b.overwriteBlocked(art.path, art.kind, art.out, art.set.Name) {
				art.set.KeptOld = append(art.set.KeptOld, art.path)
			} else if !b.opts.DryRun {
				if err := os.Remove(art.path); err != nil && !os.IsNotExist(err) {
					return nil, fmt.Errorf("remove empty artifact %s: %w", art.path, err)
				}
			}
			art.set.Skipped++
			continue
		}
		if b.overwriteBlocked(art.path, art.kind, art.out, art.set.Name) {
			art.set.KeptOld = append(art.set.KeptOld, art.path)
			continue
		}
		if !b.opts.DryRun {
			wrote, err := render.WriteIfChanged(art.path, art.out.Content)
			if err != nil {
				return nil, fmt.Errorf("write %s: %w", art.path, err)
			}
			if !wrote {
				continue
			}
		}
		art.set.Files = append(art.set.Files, art.path)
	}
	if !b.opts.DryRun {
		if err := b.writeReadmes(pending); err != nil {
			return nil, err
		}
		if err := b.writePlatformReadmes(); err != nil {
			return nil, err
		}
	}
	for _, sr := range setReports {
		report.Sets = append(report.Sets, *sr)
	}
	report.Warnings = b.warnings
	return report, nil
}

type pendingArtifact struct {
	set      *SetReport
	platform string
	path     string
	kind     string
	out      render.Output
}

// readmeGroup collects every artifact of one set on one platform so the
// generated README reflects what the directory actually contains.
type readmeGroup struct {
	platform string
	set      string
	paths    []string
}

// writeReadmes renders one README per <platform>/<Set>/ directory that still
// has at least one artifact on disk. A directory whose artifacts all vanished
// loses its generated README instead of advertising files that do not exist.
func (b *Builder) writeReadmes(pending []pendingArtifact) error {
	groups := make(map[[2]string]*readmeGroup)
	var order [][2]string
	for _, art := range pending {
		key := [2]string{art.platform, art.set.Name}
		group := groups[key]
		if group == nil {
			group = &readmeGroup{platform: art.platform, set: art.set.Name}
			groups[key] = group
			order = append(order, key)
		}
		group.paths = append(group.paths, art.path)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i][0] != order[j][0] {
			return order[i][0] < order[j][0]
		}
		return order[i][1] < order[j][1]
	})
	for _, key := range order {
		group := groups[key]
		var files []string
		for _, path := range group.paths {
			if _, err := os.Stat(path); err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return fmt.Errorf("stat %s: %w", path, err)
			}
			files = append(files, filepath.Base(path))
		}
		sort.Strings(files)
		target, err := safeJoin(b.opts.OutDir, readme.Directory(group.platform), group.set, "README.md")
		if err != nil {
			return err
		}
		if len(files) == 0 {
			if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove stale readme %s: %w", target, err)
			}
			continue
		}
		content, err := readme.Render(readme.Input{
			Platform: group.platform,
			Set:      group.set,
			BaseURL:  b.opts.BaseURL,
			Policy:   b.opts.Policy,
			Files:    files,
		})
		if err != nil {
			return fmt.Errorf("render readme for %s/%s: %w", group.platform, group.set, err)
		}
		if _, err := render.WriteIfChanged(target, content); err != nil {
			return fmt.Errorf("write %s: %w", target, err)
		}
	}
	return nil
}

// writePlatformReadmes renders the generic usage guide at the root of every
// platform directory that this build targets.
func (b *Builder) writePlatformReadmes() error {
	for _, platform := range b.renderers {
		name := platform.Name()
		target, err := safeJoin(b.opts.OutDir, readme.Directory(name), "README.md")
		if err != nil {
			return err
		}
		content, err := readme.PlatformDoc(name, b.opts.BaseURL, b.opts.Policy)
		if err != nil {
			return fmt.Errorf("render platform readme for %s: %w", name, err)
		}
		if _, err := render.WriteIfChanged(target, content); err != nil {
			return fmt.Errorf("write %s: %w", target, err)
		}
	}
	return nil
}

func (b *Builder) preparePlatform(set *ir.RuleSet, platform render.Renderer, sr *SetReport, report *Report) ([]pendingArtifact, error) {
	opts := b.renderOptions(set)
	res, err := platform.Render(set, opts)
	if err != nil {
		return nil, fmt.Errorf("set %s: %s: %w", set.Name, platform.Name(), err)
	}
	again, err := platform.Render(set, opts)
	if err != nil {
		return nil, fmt.Errorf("set %s: %s: %w", set.Name, platform.Name(), err)
	}
	if len(again.Outputs) != len(res.Outputs) {
		return nil, fmt.Errorf("set %s: %s renderer is not deterministic", set.Name, platform.Name())
	}
	for i := range res.Outputs {
		if !bytes.Equal(res.Outputs[i].Content, again.Outputs[i].Content) {
			return nil, fmt.Errorf("set %s: %s renderer is not deterministic", set.Name, platform.Name())
		}
	}
	for _, rule := range res.Dropped {
		report.Dropped = append(report.Dropped, DroppedRule{Platform: platform.Name(), Rule: rule})
	}

	dir := readme.Directory(platform.Name())
	out := make([]pendingArtifact, 0, len(res.Outputs))
	for i := range res.Outputs {
		output := res.Outputs[i]
		kind := artifactKind(platform.Name(), output.Path)
		if err := verify.SelfCheck(kind, output.Content, output.Rules); err != nil {
			return nil, fmt.Errorf("set %s: %s: %w", set.Name, platform.Name(), err)
		}
		path, err := safeJoin(b.opts.OutDir, dir, set.Name, output.Path)
		if err != nil {
			return nil, err
		}
		out = append(out, pendingArtifact{set: sr, platform: platform.Name(), path: path, kind: kind, out: output})
	}
	return out, nil
}

func (b *Builder) renderOptions(set *ir.RuleSet) render.Options {
	return render.Options{
		Author:  b.opts.Author,
		RepoURL: b.opts.RepoURL,
		Name:    set.Name,
		Policy:  b.opts.Policy,
		Now:     b.opts.Now,
	}
}

// overwriteBlocked applies the volume and recall guards against the previous
// build. On an abnormal change the old file is preserved.
func (b *Builder) overwriteBlocked(path, kind string, out render.Output, setName string) bool {
	old, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			b.warn(fmt.Sprintf("set %s: cannot read %s: %v", setName, path, err))
		}
		return false
	}
	oldRules, err := verify.ParseEntries(kind, old)
	if err != nil {
		b.warn(fmt.Sprintf("set %s: cannot parse existing %s: %v; overwriting", setName, path, err))
		return false
	}
	if err := verify.SizeGuard(len(oldRules), len(out.Rules)); err != nil {
		b.warn(fmt.Sprintf("set %s: %s: %v; keeping previous file", setName, path, err))
		return true
	}
	if kind != "adguard" {
		recall := verify.Recall(verify.Keys(oldRules), verify.Keys(out.Rules))
		if recall < verify.RecallThreshold {
			b.warn(fmt.Sprintf("set %s: %s: recall %.1f%% below %.0f%%; keeping previous file",
				setName, path, recall*100, verify.RecallThreshold*100))
			return true
		}
	}
	return false
}

func artifactKind(platform, path string) string {
	switch platform {
	case "surge":
		if strings.HasSuffix(path, "_Domain.list") {
			return "surge-domain"
		}
		return "surge"
	case "quantumultx":
		return "qx"
	case "singbox":
		if strings.HasSuffix(path, ".srs") {
			return "singbox-srs"
		}
		return "singbox"
	default:
		return platform
	}
}

func safeJoin(base string, parts ...string) (string, error) {
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	path := filepath.Join(append([]string{baseAbs}, parts...)...)
	clean := filepath.Clean(path)
	if clean != baseAbs && !strings.HasPrefix(clean, baseAbs+string(os.PathSeparator)) {
		return "", fmt.Errorf("refusing to write outside output directory: %s", path)
	}
	return clean, nil
}
