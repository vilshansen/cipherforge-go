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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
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
	vendor          bool
	race            bool
	skipTests       bool
	skipIntegration bool
	noCompress      bool
	verbose         bool
	useVendor       bool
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
	cfg.vendor = *vendor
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

	if cfg.vendor {
		sectionf("Vendoring")
		infof("go mod vendor (requires network)")
		if out, err := runCmd(root, nil, "go", "mod", "vendor"); err != nil {
			return fmt.Errorf("go mod vendor failed: %v", combine(out, err))
		}
		okf("vendor/ created")
	}
	if _, err := os.Stat(filepath.Join(root, "vendor", "modules.txt")); err == nil {
		cfg.useVendor = true
		infof("using vendored dependencies (offline)")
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

// findRoot walks up until it finds the module root (go.mod).
func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("not inside the Cipherforge module (go.mod not found)")
		}
		dir = parent
	}
}

func parsePlatforms(spec string) ([]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "all" {
		return append([]string(nil), supportedTargets...), nil
	}
	known := map[string]bool{}
	for _, t := range supportedTargets {
		known[t] = true
	}
	var out []string
	for _, raw := range strings.Split(spec, ",") {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if !known[t] {
			return nil, fmt.Errorf("unknown platform %q (known: %s)", t, strings.Join(supportedTargets, ", "))
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, errors.New("no platforms selected")
	}
	return out, nil
}

// resolveVersion prefers the explicit flag, then VERSION, then the value in the
// binary itself, so the version is only maintained in one place by default.
func resolveVersion(root, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if env := os.Getenv("VERSION"); env != "" {
		return env, nil
	}
	src, err := os.ReadFile(filepath.Join(root, "cmd", "cfo", "main.go"))
	if err != nil {
		return "", fmt.Errorf("cannot read cmd/cfo/main.go for the version: %w", err)
	}
	m := regexp.MustCompile(`(?m)^var Version = "([^"]+)"`).FindSubmatch(src)
	if m == nil {
		return "", errors.New("cannot find `var Version = ...` in cmd/cfo/main.go")
	}
	return string(m[1]), nil
}

func gitCommit(root string) string {
	out, err := runCmd(root, nil, "git", "rev-parse", "--short", "HEAD")
	if err != nil {
		return "unknown"
	}
	s := strings.TrimSpace(out)
	if s == "" {
		return "unknown"
	}
	return s
}

func goVersion() string {
	out, err := runCmd("", nil, "go", "version")
	if err != nil {
		return "unknown"
	}
	fields := strings.Fields(out)
	if len(fields) >= 3 {
		return fields[2]
	}
	return strings.TrimSpace(out)
}

// buildEnv returns the environment for a child process with CGO/GOOS/GOARCH and
// module mode set explicitly, so the caller's environment cannot leak in.
func buildEnv(cfg config, goos, goarch string) []string {
	env := os.Environ()
	kv := map[string]string{
		"CGO_ENABLED": "0",
		"GOTOOLCHAIN": "local",
	}
	if goos != "" {
		kv["GOOS"] = goos
	}
	if goarch != "" {
		kv["GOARCH"] = goarch
	}
	if cfg.useVendor {
		kv["GOFLAGS"] = "-mod=vendor"
		kv["GOPROXY"] = "off"
	}
	return mergeEnv(env, kv)
}

func mergeEnv(env []string, overrides map[string]string) []string {
	seen := make(map[string]bool, len(overrides))
	out := make([]string, 0, len(env)+len(overrides))
	for _, entry := range env {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		if val, ok := overrides[key]; ok {
			out = append(out, key+"="+val)
			seen[key] = true
			continue
		}
		out = append(out, entry)
	}
	for key, val := range overrides {
		if !seen[key] {
			out = append(out, key+"="+val)
		}
	}
	return out
}

// runCmd runs a command and returns its combined output.
func runCmd(dir string, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func combine(out string, err error) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return err.Error()
	}
	return err.Error() + ": " + out
}

func runUnitTests(cfg config) error {
	sectionf("Unit tests")
	args := []string{"test"}
	if cfg.race {
		if cgoEnabled() {
			infof("race detector enabled")
			args = append(args, "-race")
		} else {
			warnf("race detector requested but CGO is unavailable; running without it")
		}
	}
	if cfg.verbose {
		args = append(args, "-v")
	}
	args = append(args, "./...")

	// Stream the output: `go test ./...` prints one line per package as it
	// finishes, which is the progress feedback users need during the first,
	// uncached build. The buffer still gets a copy for the panic check below.
	infof("go %s", strings.Join(args, " "))
	start := time.Now()
	out, err := runCmdStreaming(cfg.root, buildEnv(cfg, "", ""), "go", args...)
	if err != nil {
		return fmt.Errorf("unit tests failed: %s", combine(out, err))
	}
	if strings.Contains(out, "panic:") {
		return fmt.Errorf("test panic detected:\n%s", tailLines(out, 40))
	}
	okf("all unit tests passed (%s)", time.Since(start).Round(100*time.Millisecond))
	return nil
}

// runCmdStreaming runs a command with its output forwarded live to the user's
// streams, returning a copy for post-hoc inspection.
func runCmdStreaming(dir string, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env
	}
	var buf bytes.Buffer
	cmd.Stdout = io.MultiWriter(os.Stdout, &buf)
	cmd.Stderr = io.MultiWriter(os.Stderr, &buf)
	err := cmd.Run()
	return buf.String(), err
}

// tailLines returns at most the last n lines of s, so a failed test run does not
// dump megabytes of output.
func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) <= n {
		return s
	}
	return strings.Join(lines[len(lines)-n:], "\n")
}

func cgoEnabled() bool {
	out, err := runCmd("", nil, "go", "env", "CGO_ENABLED")
	return err == nil && strings.TrimSpace(out) == "1"
}

func runIntegrationStage(cfg config) error {
	sectionf("Integration tests")

	exe := "cfo"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	tmp := cfg.distPath(".integration")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	bin := filepath.Join(tmp, exe)
	args := []string{"build", "-trimpath", "-buildvcs=false", "-o", bin, "./cmd/cfo"}
	if out, err := runCmd(cfg.root, buildEnv(cfg, "", ""), "go", args...); err != nil {
		return fmt.Errorf("building integration binary: %s", combine(out, err))
	}

	failures, err := runIntegrationSuite(bin, filepath.Join(tmp, "work"))
	if err != nil {
		return err
	}
	if len(failures) > 0 {
		return fmt.Errorf("%d integration test(s) failed", len(failures))
	}
	okf("all integration tests passed")
	return nil
}

func compileTargets(cfg config) error {
	sectionf("Compiling %d target(s) with %d job(s)", len(cfg.platforms), cfg.jobs)
	originals := cfg.distPath(distOriginals)
	if err := os.RemoveAll(cfg.distPath()); err != nil {
		return err
	}
	if err := os.MkdirAll(originals, 0o755); err != nil {
		return err
	}

	ldflags := fmt.Sprintf("-s -w -X main.Version=%s -X main.GitCommit=%s", cfg.version, cfg.gitCommit)

	type result struct {
		target string
		err    error
	}
	results := make(chan result, len(cfg.platforms))
	sem := make(chan struct{}, cfg.jobs)
	var wg sync.WaitGroup

	for _, target := range cfg.platforms {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			goos, goarch, _ := strings.Cut(target, "/")
			name := "cfo"
			if goos == "windows" {
				name += ".exe"
			}
			outPath := filepath.Join(originals, goos, goarch, name)
			if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
				results <- result{target, err}
				return
			}
			args := []string{"build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", outPath, "./cmd/cfo"}
			// Vendoring is conveyed through GOFLAGS in buildEnv; passing
			// -mod=vendor here would make `go` treat it as an import path.
			out, err := runCmd(cfg.root, buildEnv(cfg, goos, goarch), "go", args...)
			if err != nil {
				results <- result{target, fmt.Errorf("%s: %s", target, combine(out, err))}
				return
			}
			okf("built %s", target)
			results <- result{target, nil}
		}(target)
	}
	wg.Wait()
	close(results)

	var failed []string
	for r := range results {
		if r.err != nil {
			errorf("%v", r.err)
			failed = append(failed, r.target)
		}
	}
	sort.Strings(failed)
	if len(failed) > 0 {
		return fmt.Errorf("%d target(s) failed: %s", len(failed), strings.Join(failed, ", "))
	}
	return nil
}

func packageArtifacts(cfg config) error {
	originals := cfg.distPath(distOriginals)

	// UPX is optional: compress a copy only when the tool is present, and skip
	// Mach-O binaries, which UPX does not handle correctly and which would lose
	// their code signature.
	if !cfg.noCompress {
		if _, err := exec.LookPath("upx"); err == nil {
			sectionf("UPX compression")
			if err := compressBinaries(cfg, originals); err != nil {
				return err
			}
		} else {
			warnf("upx not found — skipping compression (use -no-compress to silence this)")
		}
	}

	sectionf("Checksums")
	if err := writeChecksums(cfg, originals); err != nil {
		return err
	}

	sectionf("Source archive")
	if err := writeSourceArchive(cfg); err != nil {
		return err
	}
	return nil
}

func compressBinaries(cfg config, originals string) error {
	compressed := cfg.distPath(distCompressed)
	var files []string
	err := filepath.WalkDir(originals, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, rerr := filepath.Rel(originals, path)
		if rerr != nil {
			return rerr
		}
		goos := strings.Split(filepath.ToSlash(rel), "/")[0]
		if goos == "darwin" {
			infof("skipping UPX for %s (Mach-O signatures)", filepath.ToSlash(rel))
			return nil
		}
		dst := filepath.Join(compressed, rel)
		if err := copyFile(path, dst); err != nil {
			return err
		}
		files = append(files, dst)
		return nil
	})
	if err != nil {
		return err
	}
	for _, f := range files {
		if out, uerr := runCmd("", nil, "upx", "-9", f); uerr != nil {
			warnf("UPX skipped %s: %s", filepath.Base(f), strings.TrimSpace(out))
			continue
		}
		okf("compressed %s", relTo(cfg, f))
	}
	return nil
}

func writeChecksums(cfg config, originals string) error {
	var paths []string
	err := filepath.WalkDir(originals, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(paths)

	var b strings.Builder
	for _, p := range paths {
		sum, err := fileSHA256(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(originals, p)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  ./%s\n", sum, filepath.ToSlash(rel))
	}
	out := cfg.distPath("checksums.txt")
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if line != "" {
			okf("%s", line)
		}
	}
	infof("SHA256 checksums -> %s", relTo(cfg, out))
	return nil
}

// writeSourceArchive prefers `git archive` (so the archive is exactly the
// committed tree) and falls back to a tarball of the working tree, which keeps
// builds working from a plain source download with no .git directory.
func writeSourceArchive(cfg config) error {
	out := cfg.distPath("cipherforge_source.tar.gz")
	if _, err := runCmd(cfg.root, nil, "git", "rev-parse", "--git-dir"); err == nil {
		if msg, err := runCmd(cfg.root, nil, "git", "archive", "--format=tar.gz", "--output="+out, "HEAD"); err == nil {
			okf("source archive (git archive) -> %s", relTo(cfg, out))
			return nil
		} else {
			warnf("git archive failed, falling back to tarball: %s", strings.TrimSpace(msg))
		}
	}
	if err := tarGzTree(cfg.root, out); err != nil {
		return err
	}
	okf("source archive (tarball) -> %s", relTo(cfg, out))
	return nil
}

var archiveExcludes = []string{
	".git", ".build", "dist", "vendor", "test/test_data",
	"cipherforge_releases", "release-assets",
}

func tarGzTree(root, dest string) error {
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		for _, ex := range archiveExcludes {
			if rel == ex || strings.HasPrefix(rel, ex+"/") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if !d.IsDir() && (strings.HasSuffix(rel, ".cfo") || strings.HasSuffix(rel, ".bin") || strings.HasSuffix(rel, ".test")) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = rel
		if d.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(tw, src)
		return err
	})
	if walkErr != nil {
		return walkErr
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func summarise(cfg config) {
	sectionf("Output")
	dist := cfg.distPath()
	var files []string
	_ = filepath.WalkDir(dist, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files = append(files, path)
		return nil
	})
	sort.Strings(files)
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			continue
		}
		fmt.Printf("  %-58s %8.1f MiB\n", relTo(cfg, f), float64(info.Size())/(1<<20))
	}
	fmt.Println()
	okf("build complete — version %s (%s)", cfg.version, cfg.gitCommit)
}

func cleanCache() error {
	if out, err := runCmd("", nil, "go", "clean", "-cache"); err != nil {
		return fmt.Errorf("go clean -cache: %s", combine(out, err))
	}
	if out, err := runCmd("", nil, "go", "clean", "-testcache"); err != nil {
		return fmt.Errorf("go clean -testcache: %s", combine(out, err))
	}
	okf("Go build cache and test cache cleaned")
	return nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// validateDistDir refuses output directories that would make the build delete
// something it must not. compileTargets removes -dist recursively, so a typo
// like "-dist ." or "-dist .." would otherwise wipe the repository or its
// parent. The old shell script had this guard; the Go tool needs it too.
func validateDistDir(root, dir string) error {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." || clean == ".." {
		return fmt.Errorf("-dist %q is not a safe output directory", dir)
	}
	// A path whose parent is itself is a filesystem root: "/" on Unix, `C:\` on
	// Windows. Comparing against string(filepath.Separator) directly does not
	// work, because on Unix that is the same literal as "/" and the switch case
	// would be a duplicate.
	if filepath.Dir(clean) == clean {
		return fmt.Errorf("-dist %q is a filesystem root, not a safe output directory", dir)
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return fmt.Errorf("-dist %q: %w", dir, err)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	if abs == absRoot {
		return fmt.Errorf("-dist %q would remove the repository itself", dir)
	}
	if abs == filepath.Dir(absRoot) {
		return fmt.Errorf("-dist %q would remove the repository's parent directory", dir)
	}
	// Any other ancestor of the repository is equally destructive.
	if rel, relErr := filepath.Rel(abs, absRoot); relErr == nil &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "." {
		return fmt.Errorf("-dist %q is a parent of the repository", dir)
	}
	return nil
}

// distPath joins the output directory with any sub-paths. An absolute -dist is
// honoured as-is (filepath.Join would otherwise silently nest it under the
// repository root, which matters for CI jobs that write to /tmp).
func (c config) distPath(parts ...string) string {
	base := c.distDir
	if !filepath.IsAbs(base) {
		base = filepath.Join(c.root, base)
	}
	return filepath.Join(append([]string{base}, parts...)...)
}

func relTo(cfg config, path string) string {
	rel, err := filepath.Rel(cfg.root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}
