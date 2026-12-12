package publish

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// StageOptions describes where a staged result goes and how failures are
// handled.
type StageOptions struct {
	// Dest is the final path, or "-" for stdout.
	Dest string
	// Force replaces an existing Dest.
	Force bool
	// TempPattern names the staging file, e.g. ".cfo-encrypt-*".
	TempPattern string
	// WipeOnFailure overwrites the staged bytes before removing them. Set it
	// when the staged content is plaintext.
	WipeOnFailure bool
	// StageStdout authenticates the whole payload before releasing it: the
	// result is staged and only copied to stdout on success. Without it, a
	// stdout destination is written directly.
	StageStdout bool
}

// Stage runs write against a staging file and publishes the result.
//
// A file destination is staged in its own directory and renamed into place only
// after write, Sync and Close succeed, so an interrupted operation never leaves
// a partial file at the final path. On any failure the staging file is removed
// (and wiped first when WipeOnFailure is set).
//
// A "-" destination is written directly to stdout unless StageStdout is set, in
// which case the bytes are staged first and copied out only on success.
func Stage(opts StageOptions, write func(*os.File) error) error {
	if opts.Dest == "-" && !opts.StageStdout {
		return write(os.Stdout)
	}

	var (
		out *os.File
		err error
	)
	if opts.Dest == "-" {
		out, err = createStdoutStaging()
	} else {
		out, err = os.CreateTemp(filepath.Dir(opts.Dest), opts.TempPattern)
	}
	if err != nil {
		return fmt.Errorf("cannot create staging file: %w", err)
	}
	writePath := out.Name()

	discard := func() {
		out.Close()
		if opts.WipeOnFailure {
			_ = WipeAndRemove(writePath)
			return
		}
		_ = os.Remove(writePath)
	}

	if err := write(out); err != nil {
		discard()
		return err
	}
	if err := out.Sync(); err != nil {
		discard()
		return err
	}
	if err := out.Close(); err != nil {
		discard()
		return err
	}

	if opts.Dest == "-" {
		if err := copyFileTo(os.Stdout, writePath); err != nil {
			_ = WipeAndRemove(writePath)
			return err
		}
		_ = WipeAndRemove(writePath)
		return nil
	}

	if err := Publish(writePath, opts.Dest, opts.Force); err != nil {
		discard()
		return err
	}
	return nil
}

// createStdoutStaging creates the file that stdout-bound plaintext is staged in.
//
// It prefers the system temp directory, but falls back to the working directory:
// hardened and sandboxed environments can deny a process write access to the
// system temp directory, and a decryption to stdout should not fail merely
// because of where its staging file lives.
func createStdoutStaging() (*os.File, error) {
	f, err := os.CreateTemp("", ".cfo-stdout-*")
	if err == nil {
		return f, nil
	}
	fallback, ferr := os.CreateTemp(".", ".cfo-stdout-*")
	if ferr != nil {
		return nil, fmt.Errorf("temp directory: %v; working directory: %v", err, ferr)
	}
	return fallback, nil
}

// copyFileTo copies the contents of path to w.
func copyFileTo(w io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	buf := make([]byte, 64*1024)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// DescribeExists rewrites an ExistsError with the caller's wording, so the CLI
// and the TUI can each present their own remedy.
func DescribeExists(err error, format string) error {
	var exists *ExistsError
	if errors.As(err, &exists) {
		return fmt.Errorf(format, exists.Path)
	}
	return err
}
