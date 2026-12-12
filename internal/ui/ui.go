// Package ui provides terminal I/O utilities for the Cipherforge CLI:
// formatted output messages and password prompts with star masking.
//
// # Go Language Notes for Java Developers
//
//   - `fmt.Fprintf(os.Stderr, ...)` writes to stderr (like System.err.printf).
//     Prompts and warnings go to stderr so they don't interfere with stdout piping.
//
//   - `term.IsTerminal(fd)` detects whether a file descriptor is a TTY
//     (like Java's `System.console() != null`). Used to decide between
//     interactive star-masked input and plain stdin pipe reads.
//
//   - `term.MakeRaw(fd)` puts the terminal in raw mode (disables line
//     buffering, echo). Like Java's Console.readPassword() but with more
//     control. The old terminal state is restored via defer.
//
//   - `syscall.Stdin` is the integer file descriptor for stdin (0).
//     In Go, you pass the fd to terminal functions rather than using
//     the *os.File directly.
//
//   - `switch` without an expression is cleaner than long if-else chains:
//     switch {
//     case b == '\r':
//     ...
//     case b == 3:
//     ...
//     }
package ui

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/vilshansen/cipherforge-go/internal/crypto"
	"golang.org/x/term"
)

// PrintWarning prints a warning to stderr in tar style:
//
//	cfo: warning: <message>
//
// Warnings go to stderr so they don't corrupt stdout when piping.
func PrintWarning(msg string) {
	fmt.Fprintf(os.Stderr, "cfo: warning: %s\n", msg)
}

// PrintError prints an error to stderr in tar style:
//
//	cfo: <message>
func PrintError(msg string) {
	fmt.Fprintf(os.Stderr, "cfo: %s\n", msg)
}

// ReadPasswordFromTerminal reads a password from the terminal with hidden input.
//
// Two modes:
//  1. Interactive terminal: uses term.ReadPassword (like Java's
//     Console.readPassword() — input is not echoed).
//  2. Piped/non-terminal stdin: reads a single line with echo (used for
//     scripting: `echo "pwd" | cfo -d file.cfo`).
//
// The prompt goes to stderr so it doesn't contaminate stdout.
func ReadPasswordFromTerminal(prompt string) ([]byte, error) {
	fd := int(syscall.Stdin) // syscall.Stdin = 0 (the Unix fd for stdin)
	if term.IsTerminal(fd) {
		// Interactive mode: use ReadPassword which disables echo.
		fmt.Fprint(os.Stderr, prompt)
		bytePassword, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr) // Newline after password input
		return bytePassword, err
	}

	// Non-interactive mode (piped input): read a single line. Input here is
	// scripted (`echo "$SECRET" | cfo -d file.cfo`) and is read with the same
	// pre-allocated, residue-free buffer as interactive input.
	return readPasswordLine(os.Stdin)
}

// maxPasswordInput is the capacity pre-allocated for a password read from a
// terminal or a pipe. A generated secret is 54 characters as displayed and the
// longest historical format was 64, so this leaves ample headroom: append cannot
// grow the slice for any realistic input. Longer input still works; it simply
// reallocates.
//
// Growth is worth avoiding because each reallocation abandons the previous
// backing array on the heap with a real prefix of the secret in it. Only the
// final slice reaches crypto.ZeroBytes, so those abandoned copies are never
// wiped — and unlike the returned buffer they are not covered by mlock either.
const maxPasswordInput = 256

// readBytewise reads r one byte at a time, passing each byte to handle. It
// stops when handle returns true. The caller keeps the collected bytes in its
// own closure, so no reusable buffer ever holds a second copy of the secret.
func readBytewise(r io.Reader, handle func(byte) bool) error {
	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if n > 0 && handle(buf[0]) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readPasswordLine reads one line from r and returns it without its trailing
// newline.
//
// Bytes are read one at a time into a pre-allocated buffer so that the slice
// handed back to the caller is the only one holding the secret. A buffered
// reader would keep a second copy in a reusable internal buffer that cannot be
// zeroed.
func readPasswordLine(r io.Reader) ([]byte, error) {
	password := make([]byte, 0, maxPasswordInput)
	ended := false

	err := readBytewise(r, func(b byte) bool {
		if b == '\n' {
			ended = true
			return true
		}
		password = append(password, b)
		return false
	})
	if err == io.EOF && !ended {
		if len(password) == 0 {
			return nil, fmt.Errorf("unexpected end of input")
		}
		return password, nil
	}
	if err != nil {
		return nil, err
	}
	// A Windows-style line ending leaves a stray CR behind, which is not part
	// of the secret.
	return bytes.TrimSuffix(password, []byte("\r")), nil
}

// ReadPasswordStarred reads a password with star masking (one * per character).
//
// This provides visual feedback during typing (unlike term.ReadPassword which
// is completely silent) while still hiding the actual password.
//
// Implementation: puts the terminal in raw mode (disables line buffering and
// echo), then reads one byte at a time and prints a * for each character.
//
// Terminal raw mode details:
//   - term.MakeRaw(fd) disables canonical mode (line buffering) and echo.
//     The old terminal state is captured and restored via defer, ensuring
//     the terminal is returned to normal even if an error occurs.
//   - Raw mode means we receive each keypress immediately as a byte,
//     rather than waiting for Enter and getting the whole line at once.
//
// Special keys handled:
//   - Enter (CR or LF): finishes input and returns the password
//   - Ctrl+C (byte 3): cancels input, wipes the password buffer, returns error
//   - Backspace (127 or \b): removes the last character, prints "\b \b" to
//     erase the * from the screen and zeroes the removed byte in the buffer
//   - Printable ASCII (32–126): appends to password, prints a *
//
// Non-ASCII input (e.g., UTF-8 multi-byte characters) is silently ignored
// because the check `b >= 32 && b < 127` only passes single-byte characters.
// This is intentional — passwords are expected to be ASCII for portability.
//
// All prompts and * output go to stderr so they don't affect stdout piping.
func ReadPasswordStarred(prompt string) ([]byte, error) {
	fd := int(syscall.Stdin)
	// If stdin is not a terminal (pipe/redirect), fall back to plain read.
	if !term.IsTerminal(fd) {
		return ReadPasswordFromTerminal(prompt)
	}

	// Put terminal in raw mode: disable canonical processing and echo.
	// oldState is the original terminal settings (like termios struct).
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return nil, fmt.Errorf("failed to set raw terminal mode: %w", err)
	}
	// Restore terminal settings when the function returns.
	// This runs even on error/panic — the user's terminal is never
	// left in raw mode.
	defer term.Restore(fd, oldState)

	// Print the prompt to stderr.
	fmt.Fprint(os.Stderr, prompt)

	// Pre-allocated so typing never grows the slice: see maxPasswordInput.
	password := make([]byte, 0, maxPasswordInput)
	cancelled := false

	err = readBytewise(os.Stdin, func(b byte) bool {
		switch {
		case b == '\r' || b == '\n':
			// Enter key — finish input. Print \r\n to move the next line.
			fmt.Fprint(os.Stderr, "\r\n")
			return true

		case b == 3:
			// Ctrl+C (ASCII ETX = 0x03) — cancel input.
			fmt.Fprint(os.Stderr, "\r\n")
			cancelled = true
			return true

		case b == 127 || b == '\b':
			// Backspace: zero the last byte, drop it, erase its *.
			if len(password) > 0 {
				crypto.ZeroBytes(password[len(password)-1:])
				password = password[:len(password)-1]
				fmt.Fprint(os.Stderr, "\b \b")
			}

		case b >= 32 && b < 127:
			// Printable ASCII: append and echo one *.
			password = append(password, b)
			fmt.Fprint(os.Stderr, "*")
		}
		return false
	})
	if err != nil {
		crypto.ZeroBytes(password)
		return nil, fmt.Errorf("failed to read password input: %w", err)
	}
	if cancelled {
		crypto.ZeroBytes(password)
		return nil, fmt.Errorf("cancelled by user")
	}
	return password, nil
}
