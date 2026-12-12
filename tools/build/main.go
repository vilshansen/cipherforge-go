// Command build is Cipherforge's single build entry point.
//
// It replaces the previously duplicated build-all.sh / build-all.ps1 pair with
// one implementation, so the two platforms cannot drift apart (they already had:
// the shell script produced checksums, a source archive and UPX-compressed
// binaries, while the PowerShell script produced none of those).
//
// Usage:
//
//	go run ./tools/build                      # all targets, tests, packaging
//	go run ./tools/build -platforms linux/amd64,darwin/arm64
//	go run ./tools/build -race                # unit tests under the race detector
//	go run ./tools/build -skip-integration
//	go run ./tools/build -clean-cache
//
// The tool only needs a Go toolchain. It uses the standard library for hashing,
// archives and the integration suite, so no jq/curl/bash/upx requirement is
// imposed on the build host (UPX is used only if it happens to be installed).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
)

// supportedTargets is the complete set of cross-compilation targets. Keeping it
// in one place is what lets the tool validate -platforms and report the list.
var supportedTargets = []string{
	"linux/amd64",
	"linux/arm64",
	"linux/386",
	"windows/amd64",
	"windows/386",
	"darwin/amd64",
	"darwin/arm64",
	"freebsd/amd64",
}

const (
	distOriginals  = "originals"
	distCompressed = "compressed"
)

type config struct {
	root            string
	version         string
	gitCommit       string
	platforms       []string
	distDir         string
	jobs            int
	doVendor        bool // run go mod vendor before building
	race            bool
	skipTests       bool
	skipIntegration bool
	noCompress      bool
	verbose         bool
	buildFromVendor bool // vendor/ exists, so build with -mod=vendor
}

// logMu serialises output from the parallel build workers.
var logMu sync.Mutex

func infof(format string, a ...any)  { logf("[INFO]  "+format, a...) }
func okf(format string, a ...any)    { logf("[OK]    "+format, a...) }
func warnf(format string, a ...any)  { logf("[WARN]  "+format, a...) }
func errorf(format string, a ...any) { logf("[ERROR] "+format, a...) }

func logf(format string, a ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Printf(format+"\n", a...)
}

func sectionf(format string, a ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Printf("\n%s\n  %s\n%s\n", strings.Repeat("=", 54), fmt.Sprintf(format, a...), strings.Repeat("=", 54))
}

func main() {
	if err := run(); err != nil {
		errorf("%v", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := findRoot()
	if err != nil {
		return err
	}

	cfg := config{root: root}
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // we print our own usage
	var (
		platforms      = fs.String("platforms", "all", "comma-separated os/arch list, or \"all\"")
		version        = fs.String("version", "", "version string (default: read from cmd/cfo)")
		distDir        = fs.String("dist", "dist", "output directory")
		jobs           = fs.Int("jobs", 0, "parallel build jobs (default: number of CPUs)")
		vendor         = fs.Bool("vendor", false, "run 'go mod vendor' and build offline from vendor/")
		race           = fs.Bool("race", false, "run unit tests with the race detector (needs CGO)")
		skipTests      = fs.Bool("skip-tests", false, "skip unit tests")
		skipIntegr     = fs.Bool("skip-integration", false, "skip the integration suite")
		noCompress     = fs.Bool("no-compress", false, "skip UPX compression")
		verbose        = fs.Bool("verbose", false, "stream per-test output (go test -v)")
		cleanCacheOnly = fs.Bool("clean-cache", false, "clean Go build and test caches, then exit")
		help           = fs.Bool("help", false, "show this help")
	)
	if err := fs.Parse(os.Args[1:]); err != nil {
		usage(os.Stderr)
		return err
	}
	if *help {
		usage(os.Stdout)
		return nil
	}
	if fs.NArg() > 0 {
		usage(os.Stderr)
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	if *cleanCacheOnly {
		return cleanCache()
	}

	if err := os.Chdir(root); err != nil {
		return err
	}

	cfg.platforms, err = parsePlatforms(*platforms)
	if err != nil {
		return err
	}
	cfg.distDir = *distDir
	if err := validateDistDir(root, cfg.distDir); err != nil {
		return err
	}
	cfg.jobs = *jobs
	if cfg.jobs <= 0 {
		cfg.jobs = runtime.NumCPU()
	}
	if cfg.jobs > len(cfg.platforms) {
		cfg.jobs = len(cfg.platforms)
	}
	if cfg.jobs < 1 {
		cfg.jobs = 1
	}
	cfg.doVendor = *vendor
	cfg.race = *race
	cfg.skipTests = *skipTests
	cfg.skipIntegration = *skipIntegr
	cfg.noCompress = *noCompress
	cfg.verbose = *verbose
	cfg.gitCommit = gitCommit(root)
	cfg.version, err = resolveVersion(root, *version)
	if err != nil {
		return err
	}

	// GOTOOLCHAIN=local: never download a Go toolchain behind the user's back.
	if err := os.Setenv("GOTOOLCHAIN", "local"); err != nil {
		return err
	}

	if err := prepareVendor(&cfg); err != nil {
		return err
	}

	sectionf("Cipherforge build")
	infof("version : %s", cfg.version)
	infof("commit  : %s", cfg.gitCommit)
	infof("targets : %d (%s)", len(cfg.platforms), strings.Join(cfg.platforms, ", "))
	infof("go      : %s", goVersion())

	if !cfg.skipTests {
		if err := runUnitTests(cfg); err != nil {
			return err
		}
	}

	if !cfg.skipIntegration {
		if err := runIntegrationStage(cfg); err != nil {
			return err
		}
	}

	if err := compileTargets(cfg); err != nil {
		return err
	}
	if err := packageArtifacts(cfg); err != nil {
		return err
	}
	summarise(cfg)
	return nil
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `Cipherforge build

Usage:
  go run ./tools/build [flags]

Flags:
  -platforms list   comma-separated os/arch targets, or "all" (default "all")
  -version string   version stamp (default: read from cmd/cfo/main.go)
  -dist dir         output directory (default "dist")
  -jobs n           parallel build jobs (default: number of CPUs)
  -vendor           run "go mod vendor" first, then build offline
  -race             run unit tests under the race detector (needs CGO)
  -skip-tests       skip unit tests
  -skip-integration skip the integration suite
  -no-compress      skip UPX compression of the release binaries
  -verbose          stream per-test output (go test -v)
  -clean-cache      clean Go build and test caches, then exit

Targets:
  %s
`, strings.Join(supportedTargets, "\n  "))
}

var archiveExcludes = []string{
	".git", ".build", "dist", "vendor", "test/test_data",
	"cipherforge_releases", "release-assets",
}
