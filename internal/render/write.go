package render

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// WriteIfChanged writes content to path only when the entry set changed.
// A pure timestamp or ordering difference keeps the existing file untouched.
// It reports whether the file was written.
func WriteIfChanged(path string, content []byte) (bool, error) {
	existing, err := os.ReadFile(path)
	if err == nil {
		if bytes.Equal(existing, content) {
			return false, nil
		}
		// Line-oriented comparison only makes sense for text artifacts.
		if !isBinary(existing) && !isBinary(content) && sameEntries(existing, content) {
			return false, nil
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		os.Remove(name)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return false, err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return false, err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return false, err
	}
	return true, nil
}

// isBinary reports whether data is a compiled artifact rather than text.
func isBinary(data []byte) bool {
	return bytes.HasPrefix(data, []byte("SRS")) || bytes.IndexByte(data, 0) >= 0
}

// sameEntries compares the non-comment entry sets of two files.
func sameEntries(a, b []byte) bool {
	left := entrySet(a)
	right := entrySet(b)
	if len(left) != len(right) {
		return false
	}
	for entry := range left {
		if _, ok := right[entry]; !ok {
			return false
		}
	}
	return true
}

func entrySet(data []byte) map[string]struct{} {
	out := make(map[string]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		entry := normalizeEntry(line)
		if entry == "" {
			continue
		}
		out[entry] = struct{}{}
	}
	return out
}

func normalizeEntry(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") ||
		strings.HasPrefix(line, ";") || line == "payload:" || line == "rules:" {
		return ""
	}
	line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
	if len(line) >= 2 {
		if (line[0] == '\'' && line[len(line)-1] == '\'') || (line[0] == '"' && line[len(line)-1] == '"') {
			line = line[1 : len(line)-1]
		}
	}
	return line
}
