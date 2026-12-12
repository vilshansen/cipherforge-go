package tui

import (
	"bytes"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/vilshansen/cipherforge-go/internal/armor"
	"github.com/vilshansen/cipherforge-go/pkg/cipherforge"
)

// pasteTextModel returns a Model on the text-input screen, sized like a typical
// terminal, ready to receive a simulated bracketed paste.
func pasteTextModel(operation string) Model {
	m := Model{
		screen: ScreenTextInput,
		workflow: workflow{
			operation: operation,
		},
		textInput: NewTextInputModel("Paste"),
	}
	m.textInput.SetSize(80, 24)
	return m
}

// armoredFixture builds an armored ciphertext of roughly n*12 bytes of
// plaintext and returns it with the secret it was encrypted under.
func armoredFixture(t *testing.T, n int) (string, []byte) {
	t.Helper()
	secret := []byte("paste-test-secret-0123456789abcdef")
	var raw bytes.Buffer
	if err := cipherforge.NewEncrypter(secret).
		Encrypt(bytes.NewReader(bytes.Repeat([]byte("hello world "), n)), &raw, nil); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	armored, err := armor.EncodeBytes(raw.Bytes())
	if err != nil {
		t.Fatalf("armor: %v", err)
	}
	return armored, secret
}

// TestTextAreaWidthFollowsTerminal covers the fixed 70-column width: it
// overflowed terminals narrower than 72 columns and left the textarea one
// character short of a 68-column armored line on a standard 80-column terminal.
func TestTextAreaWidthFollowsTerminal(t *testing.T) {
	m := NewTextInputModel("Decrypt")
	prompt := lipgloss.Width(m.area.Prompt)
	cases := []struct {
		terminal int
		want     int // desired content width, prompt excluded
	}{
		{140, textAreaMaxWidth - prompt},
		{80, 80 - textAreaChrome - prompt},
		{50, 50 - textAreaChrome - prompt},
		{20, textAreaMinWidth - prompt},
	}
	for _, tc := range cases {
		m.SetSize(tc.terminal, 30)
		if got := m.area.Width(); got != tc.want {
			t.Errorf("terminal %d columns: content width = %d, want %d", tc.terminal, got, tc.want)
		}
		if got := m.area.Height(); got < 1 {
			t.Errorf("terminal %d columns: textarea height = %d, want at least 1", tc.terminal, got)
		}
	}

	// On an 80-column terminal the usable width must hold a full armored line,
	// otherwise every line soft-wraps and the input looks truncated.
	m.SetSize(80, 30)
	if content := m.area.Width(); content < armor.BlockWidth {
		t.Errorf("usable text width %d < armored line width %d", content, armor.BlockWidth)
	}
}

// TestPastedArmorIsKeptIntactAndDecrypts is the regression test for pasting a
// message into the text input: the value must survive the textarea and decrypt.
func TestPastedArmorIsKeptIntactAndDecrypts(t *testing.T) {
	armored, secret := armoredFixture(t, 400)

	m := pasteTextModel("decrypt")
	got, _ := m.updateTextInput(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(armored), Paste: true})
	nm := got.(Model)

	value := nm.textInput.area.Value()
	if value != armored && value != armored+"\n" {
		t.Fatalf("paste altered the value: got %d characters, want %d", len(value), len(armored))
	}
	if nm.textInput.pasteRejected != 0 {
		t.Errorf("small paste was rejected (%d characters)", nm.textInput.pasteRejected)
	}

	ch := make(chan progressTickMsg, 100)
	out, err := runTextDecrypt(value, secret, ch)
	if err != nil {
		t.Fatalf("pasted armor does not decrypt: %v", err)
	}
	if !strings.Contains(out, "hello world") {
		t.Error("decrypted output does not contain the original plaintext")
	}
}

// TestOversizedPasteIsRejectedNotTruncated covers the corruption report: a
// paste longer than the limit used to be silently cut at maxTextLength, which
// left an armored message without its tail and surfaced as "corrupt input".
func TestOversizedPasteIsRejectedNotTruncated(t *testing.T) {
	withTextLimit(t, 64)

	m := pasteTextModel("decrypt")
	paste := strings.Repeat("A", maxTextLength+1)
	got, _ := m.updateTextInput(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(paste), Paste: true})
	nm := got.(Model)

	if value := nm.textInput.area.Value(); value != "" {
		t.Fatalf("rejected paste inserted %d characters; it must insert nothing", len(value))
	}
	if nm.textInput.pasteRejected != len(paste) {
		t.Errorf("pasteRejected = %d, want %d", nm.textInput.pasteRejected, len(paste))
	}
	if view := nm.textInput.View(); !strings.Contains(view, "too large") {
		t.Errorf("view does not explain the rejected paste:\n%s", view)
	}

	// Confirming must refuse to continue rather than decrypt a partial message.
	got, _ = nm.updateTextInput(tea.KeyMsg{Type: tea.KeyCtrlS})
	nm = got.(Model)
	if nm.err == nil || !strings.Contains(nm.err.Error(), "character limit") {
		t.Errorf("ctrl+s after a rejected paste: err = %v, want a limit error", nm.err)
	}
}

// TestPasteAtLimitIsAccepted makes sure the new guard does not reject a paste
// that fits exactly.
func TestPasteAtLimitIsAccepted(t *testing.T) {
	withTextLimit(t, 64)

	m := pasteTextModel("decrypt")
	paste := strings.Repeat("A", maxTextLength)
	got, _ := m.updateTextInput(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(paste), Paste: true})
	nm := got.(Model)

	if value := nm.textInput.area.Value(); len(value) != maxTextLength {
		t.Fatalf("value length = %d, want %d", len(value), maxTextLength)
	}
	if nm.textInput.pasteRejected != 0 {
		t.Errorf("a paste that fits exactly was rejected (%d characters)", nm.textInput.pasteRejected)
	}
}
