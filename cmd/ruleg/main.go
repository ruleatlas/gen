// Command ruleg compiles rule sources into client-specific rule sets.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ruleg:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage()
		return nil
	case "-v", "--version", "version":
		fmt.Println("ruleg", version)
		return nil
	case "build":
		return runBuild(args[1:])
	case "check-sources":
		return runCheckSources(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "explain":
		return runExplain(args[1:])
	default:
		return fmt.Errorf("unknown command %q (try ruleg --help)", args[0])
	}
}

func usage() {
	fmt.Print(`ruleg - rule compiler

Usage:
  ruleg build [flags]           build rule sets
  ruleg check-sources [flags]   check upstream source health
  ruleg verify [flags]          verify generated artifacts in place
  ruleg explain [flags]         explain where a rule comes from

Build flags:
  --rules-dir DIR    data repository root (default ".")
  --out DIR          output repository (default "<rules-dir>/../rules-out")
  --set NAME         build one set (repeatable)
  --platform NAME    surge|clash|loon|quantumultx|adguard|singbox (repeatable)
  --dry-run          render and validate without writing
  --author NAME      header author (default "ruleatlas")
  --repo-url URL     header repository URL
  --policy NAME      Quantumult X policy column (default "Proxy")
  --vendor DIR       submodule vendor directory (default "<rules-dir>/vendor")
  --cache DIR        source cache directory
  --cache-ttl DUR    cache TTL (default 6h, 0 forces refresh)
  --workers N        concurrent downloads (default 16)
  --now TIME         fixed RFC3339 timestamp for reproducible output
`)
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}
