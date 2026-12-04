package parse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSampleCorpus locks the P1 acceptance criterion: all 21 self-owned sample
// files parse with zero unexpected loss. GEOIP is the only structural line.
func TestSampleCorpus(t *testing.T) {
	root := filepath.Join("..", "..", "..", "rules", "rules")
	if _, err := os.Stat(root); err != nil {
		t.Skip("rules corpus not checked out:", err)
	}
	files := 0
	items := 0
	skipped := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".list") {
			return nil
		}
		// Frozen snapshots added later (STUN/Direct/Emby/ClubhouseIP) are not
		// part of the original 21-file sample corpus.
		switch entry.Name() {
		case "STUN.list", "Direct.list", "Emby.list", "ClubhouseIP.list":
			return nil
		}
		files++
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		res := ParseSurge(string(data))
		items += len(res.Items)
		skipped += res.Skipped
		if entry.Name() != "GEOIP.list" && res.Skipped != 0 {
			t.Errorf("%s: %d lines skipped: %v", path, res.Skipped, res.Warnings)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files != 21 {
		t.Fatalf("sample files = %d, want 21", files)
	}
	if items != 196 {
		t.Fatalf("parsed items = %d, want 196", items)
	}
	if skipped != 1 {
		t.Fatalf("skipped = %d, want 1 (GEOIP)", skipped)
	}
}
