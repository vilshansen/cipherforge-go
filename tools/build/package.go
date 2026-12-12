package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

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
