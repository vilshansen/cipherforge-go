package main

import (
	"bytes"
	"context"
	"errors"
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
	if cfg.buildFromVendor {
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

// prepareVendor runs go mod vendor when requested and detects an existing
// vendor tree, which switches the build to -mod=vendor (offline).
func prepareVendor(cfg *config) error {
	if cfg.doVendor {
		sectionf("Vendoring")
		infof("go mod vendor (requires network)")
		if out, err := runCmd(cfg.root, nil, "go", "mod", "vendor"); err != nil {
			return fmt.Errorf("go mod vendor failed: %v", combine(out, err))
		}
		okf("vendor/ created")
	}
	if _, err := os.Stat(filepath.Join(cfg.root, "vendor", "modules.txt")); err == nil {
		cfg.buildFromVendor = true
		infof("using vendored dependencies (offline)")
	}
	return nil
}
