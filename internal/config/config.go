// Package config loads rule-set definitions from YAML.
package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Source declares one upstream file.
type Source struct {
	Repo string `yaml:"repo"`
	Path string `yaml:"path"`
	Ref  string `yaml:"ref,omitempty"`
	Type string `yaml:"type"`

	// ResolvedAt is filled by the loader with the raw URL.
	URL string `yaml:"-"`
	// LocalPath is set for self-owned data files.
	LocalPath string `yaml:"-"`
}

// Definition is a rule set: its own sources plus include/exclude relations.
type Definition struct {
	Name     string   `yaml:"name"`
	Sources  []Source `yaml:"sources"`
	Include  []string `yaml:"include"`
	Exclude  []string `yaml:"exclude"`
	Pin      string   `yaml:"pin"`
	Verified string   `yaml:"verified"`
	// File records where the definition was loaded from.
	File string `yaml:"-"`
}

// VerifiedDate parses the verified field.
func (d *Definition) VerifiedDate() (time.Time, bool) {
	if d.Verified == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{"2006-01-02", time.RFC3339} {
		if t, err := time.Parse(layout, d.Verified); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// RawURL returns the GitHub raw URL for the source, defaulting the ref to HEAD
// so repositories are never pinned to a guessed branch.
func (s Source) RawURL() string {
	if s.URL != "" {
		return s.URL
	}
	ref := s.Ref
	if ref == "" {
		ref = "HEAD"
	}
	repo := strings.TrimSuffix(strings.TrimPrefix(s.Repo, "https://github.com/"), ".git")
	path := strings.TrimPrefix(s.Path, "/")
	return "https://raw.githubusercontent.com/" + repo + "/" + ref + "/" + path
}

// URLOrDefault is a convenience alias used by check-sources.
func (s Source) URLOrDefault() string { return s.RawURL() }

// VendorPath returns the local submodule path for this source. Percent-encoded
// path segments are decoded because the filesystem stores the real names.
func (s Source) VendorPath(root string) string {
	path := s.Path
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	return filepath.Join(root, filepath.FromSlash(s.Repo), filepath.FromSlash(path))
}

// LoadDir loads every *.yaml file in dir. Names must be unique and match the
// file name.
func LoadDir(dir string) ([]*Definition, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var defs []*Definition
	for _, entry := range entries {
		if entry.IsDir() || !isYAML(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		def, err := LoadFile(path)
		if err != nil {
			return nil, err
		}
		base := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		if def.Name == "" {
			def.Name = base
		}
		if def.Name != base {
			return nil, fmt.Errorf("%s: name %q does not match file name %q", path, def.Name, base)
		}
		defs = append(defs, def)
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Name < defs[j].Name })
	return defs, nil
}

// LoadFile loads a single definition, validating required fields.
func LoadFile(path string) (*Definition, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var def Definition
	if err := yaml.Unmarshal(data, &def); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	def.File = path
	seen := map[string]struct{}{}
	for i := range def.Sources {
		src := &def.Sources[i]
		if src.Repo == "" || src.Path == "" || src.Type == "" {
			return nil, fmt.Errorf("%s: source %d requires repo, path and type", path, i+1)
		}
		url := src.RawURL()
		if _, dup := seen[url]; dup {
			return nil, fmt.Errorf("%s: duplicate source %s", path, url)
		}
		seen[url] = struct{}{}
	}
	for _, ref := range append(append([]string{}, def.Include...), def.Exclude...) {
		if ref == def.Name {
			return nil, fmt.Errorf("%s: set %q references itself", path, def.Name)
		}
	}
	return &def, nil
}

func isYAML(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// Registry combines definitions loaded from sources/ and sets/.
type Registry struct {
	byName map[string]*Definition
}

// NewRegistry builds a registry, rejecting duplicate names.
func NewRegistry(defs ...[]*Definition) (*Registry, error) {
	r := &Registry{byName: make(map[string]*Definition)}
	for _, group := range defs {
		for _, def := range group {
			if _, exists := r.byName[def.Name]; exists {
				return nil, fmt.Errorf("duplicate rule set definition %q", def.Name)
			}
			r.byName[def.Name] = def
		}
	}
	return r, nil
}

// Get returns the definition by name.
func (r *Registry) Get(name string) (*Definition, bool) {
	def, ok := r.byName[name]
	return def, ok
}

// Add registers a definition, rejecting duplicates.
func (r *Registry) Add(def *Definition) error {
	if def == nil || def.Name == "" {
		return fmt.Errorf("definition requires a name")
	}
	if _, exists := r.byName[def.Name]; exists {
		return fmt.Errorf("duplicate rule set definition %q", def.Name)
	}
	r.byName[def.Name] = def
	return nil
}

// Names returns all set names sorted.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.byName))
	for name := range r.byName {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
