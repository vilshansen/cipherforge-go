// Package publish moves a fully written staging file into place at its final
// path, refusing to replace an existing destination unless the caller asked for
// it.
//
// Both front ends stage their output in a temporary file and move it into place
// only after the whole operation has succeeded, so an interrupted run never
// leaves a partial file at the destination. This package is that final step.
//
// It exists so the CLI and the TUI cannot drift apart on the overwrite rule:
// the CLI re-checked the destination before publishing while the TUI published
// with a bare os.Rename and no check at all.
package publish

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// ErrExists reports that the destination exists and force was not requested.
// Callers branch on it to produce their own user-facing wording, because the
// remedy differs: the CLI points at -f, the TUI has no such flag.
var ErrExists = errors.New("destination exists and force was not requested")

// ExistsError carries the path that was in the way, so callers can word their
// own message without re-parsing a formatted string.
type ExistsError struct{ Path string }

func (e *ExistsError) Error() string {
	return e.Path + ": " + ErrExists.Error()
}

// Is makes errors.Is(err, ErrExists) match the sentinel.
func (e *ExistsError) Is(target error) bool { return target == ErrExists }

// Publish moves stagingPath to destPath, atomically when both are on the same
// filesystem.
//
// With force false the destination must not exist, so a file that appeared while
// the operation was running is left untouched instead of being replaced. The
// check happens here, immediately before the move, rather than only at the start
// of the operation: the caller committed to publishing long before it gets here,
// and noticing a file that appeared in between is the entire point.
//
// The check and the move remain two operations, so this narrows the window to
// microseconds rather than closing it. Closing it needs an atomic "rename only
// if absent", which os does not expose portably: Linux has
// renameat2(RENAME_NOREPLACE) and Windows has ReplaceFile, and a hard-link trick
// (os.Link then remove) fails outright on filesystems without hard links. For a
// tool that must work on any local filesystem that trade is not worth it — an
// attacker able to create files in the destination directory can already replace
// the output directly, so what remains is a data-loss hazard for an unlucky
// legitimate file rather than a way to defeat a security control.
//
// With force true the destination is replaced unconditionally, which is what an
// explicit -f on the CLI or a confirmed overwrite in the TUI means.
func Publish(stagingPath, destPath string, force bool) error {
	if !force {
		// Lstat, not Stat: a dangling symlink at destPath still means something
		// is there, and renaming over it would destroy an artifact the user
		// created — the same class of loss this check exists to prevent.
		if _, err := os.Lstat(destPath); err == nil {
			return &ExistsError{Path: destPath}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("checking %s: %w", destPath, err)
		}
	}

	// os.Rename is atomic when src and dst are on the same filesystem, which is
	// why callers stage in the destination directory.
	if err := os.Rename(stagingPath, destPath); err != nil {
		return fmt.Errorf("atomic rename failed: %w", err)
	}
	return nil
}

// WipeAndRemove overwrites the file at path with zeros and then removes it.
//
// It exists for staged plaintext. os.Remove only unlinks the name: the data
// stays on disk until the blocks are reused, so a file removed after a failed
// decryption can still be recovered. Overwriting first shrinks that window.
//
// This is best-effort, not a guarantee. It cannot help if the process is
// killed before it runs, and journaling or copy-on-write filesystems may retain
// the original blocks regardless. It also cannot run at all on a file the
// process no longer has open — callers must close first on Windows.
func WipeAndRemove(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		// Nothing to wipe; still try to remove so a stale staging file does not
		// survive a permission problem.
		_ = os.Remove(path)
		return err
	}
	if info, serr := f.Stat(); serr == nil {
		zeros := make([]byte, 64*1024)
		var written int64
		for written < info.Size() {
			chunk := int64(len(zeros))
			if remaining := info.Size() - written; remaining < chunk {
				chunk = remaining
			}
			if _, werr := f.Write(zeros[:chunk]); werr != nil {
				break
			}
			written += chunk
		}
		_ = f.Sync()
	}
	_ = f.Close()
	return os.Remove(path)
}
