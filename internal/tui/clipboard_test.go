package tui

import (
	"errors"
	"testing"
	"time"
)

// withFakeClipboard replaces the package clipboard hooks for one test and
// returns a pointer to the fake clipboard's contents.
func withFakeClipboard(t *testing.T, initial string) *string {
	t.Helper()

	board := initial
	origRead, origWrite := clipboardRead, clipboardWrite
	clipboardRead = func() (string, error) { return board, nil }
	clipboardWrite = func(s string) error { board = s; return nil }
	t.Cleanup(func() {
		clipboardRead, clipboardWrite = origRead, origWrite
	})
	return &board
}

func TestClearClipboardAfterRemovesUnchangedSecret(t *testing.T) {
	board := withFakeClipboard(t, "generated-secret")

	msg := clearClipboardAfter(time.Millisecond, "generated-secret")()
	got, ok := msg.(clipboardExpiredMsg)
	if !ok {
		t.Fatalf("command returned %T, want clipboardExpiredMsg", msg)
	}
	if !got.cleared {
		t.Fatal("expected the clipboard to be cleared")
	}
	if *board != "" {
		t.Fatalf("clipboard = %q, want empty", *board)
	}
}

// TestClearClipboardAfterLeavesReplacedContent guards the important user-facing
// rule: if the user copied something else in the meantime, the timer must not
// wipe it.
func TestClearClipboardAfterLeavesReplacedContent(t *testing.T) {
	board := withFakeClipboard(t, "something the user copied later")

	msg := clearClipboardAfter(time.Millisecond, "the-old-secret")()
	got, ok := msg.(clipboardExpiredMsg)
	if !ok {
		t.Fatalf("command returned %T, want clipboardExpiredMsg", msg)
	}
	if got.cleared {
		t.Fatal("must not report a clear when the clipboard changed")
	}
	if *board != "something the user copied later" {
		t.Fatalf("clipboard = %q, want it untouched", *board)
	}
}

func TestClearClipboardAfterSurvivesReadFailure(t *testing.T) {
	origRead, origWrite := clipboardRead, clipboardWrite
	clipboardRead = func() (string, error) { return "", errors.New("no clipboard") }
	clipboardWrite = func(string) error {
		t.Fatal("must not write when the clipboard cannot be read")
		return nil
	}
	t.Cleanup(func() { clipboardRead, clipboardWrite = origRead, origWrite })

	msg := clearClipboardAfter(time.Millisecond, "secret")()
	got, ok := msg.(clipboardExpiredMsg)
	if !ok {
		t.Fatalf("command returned %T, want clipboardExpiredMsg", msg)
	}
	if got.cleared {
		t.Fatal("a read failure must not report a clear")
	}
}
