package tui

import (
	"bytes"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/vilshansen/cipherforge-go/internal/armor"
	"github.com/vilshansen/cipherforge-go/internal/crypto"
	"github.com/vilshansen/cipherforge-go/pkg/cipherforge"
)

// repairableSecret is a fixed 32-byte key; repairableDisplay is the printable
// form the results screen shows.
const repairableSecret = "0123456789abcdef0123456789abcdef"

var repairableDisplay = crypto.EncodeSecret([]byte(repairableSecret))

// oneEditAway returns the same key with its last byte changed.
func oneEditAway() string {
	return repairableSecret[:len(repairableSecret)-1] + "\x00"
}

func TestResultsShowsCorrectedSecret(t *testing.T) {
	m := Model{
		screen:  ScreenResults,
		width:   80,
		height:  24,
		results: buildResults("decrypt", "in.cfo", "out.txt", nil, "", "", false),
	}
	m.results.correctedSecret = repairableDisplay
	m.results.SetSize(80, 24)

	view := m.View()
	if !strings.Contains(view, "Your secret was mistyped") {
		t.Errorf("results screen does not explain the mistyped secret:\n%s", view)
	}
	if !strings.Contains(view, repairableDisplay) {
		t.Errorf("results screen does not show the corrected secret:\n%s", view)
	}
}

func TestResultsHidesCorrectedSecretOnFailure(t *testing.T) {
	m := Model{
		screen:  ScreenResults,
		width:   80,
		height:  24,
		results: buildResults("decrypt", "in.cfo", "out.txt", cipherforge.ErrNoRepair, "", "", false),
	}
	m.results.correctedSecret = repairableDisplay
	m.results.SetSize(80, 24)

	if view := m.View(); strings.Contains(view, repairableDisplay) {
		t.Errorf("failed operation must not display a corrected secret:\n%s", view)
	}
}

func TestResultsCopyKeyPrefersCorrectedSecret(t *testing.T) {
	// Use the fake clipboard: the real one needs an X11/Wayland session (or
	// xclip/xsel), which CI runners do not have, so a copy would fail there and
	// this test would be asserting on the environment rather than on the UI.
	board := withFakeClipboard(t, "")

	m := Model{
		screen:  ScreenResults,
		width:   80,
		height:  24,
		results: buildResults("decrypt", "in.cfo", "out.txt", nil, "", "", false),
	}
	m.results.correctedSecret = repairableDisplay
	m.results.SetSize(80, 24)

	updated, _ := m.updateResults(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	got, ok := updated.(Model)
	if !ok {
		t.Fatalf("updateResults returned %T, want Model", updated)
	}
	if !got.results.copiedPwd {
		t.Error("pressing c should copy the corrected secret and mark it copied")
	}
	if *board != repairableDisplay {
		t.Errorf("clipboard = %q, want the corrected secret", *board)
	}
	if view := got.View(); !strings.Contains(view, "Corrected secret copied") {
		t.Errorf("results screen does not confirm the copy:\n%s", view)
	}
}

func TestRunTextDecryptRecoversFromTypo(t *testing.T) {
	const plaintext = "recover this text"

	var raw bytes.Buffer
	if err := cipherforge.NewEncrypter([]byte(repairableSecret)).
		Encrypt(strings.NewReader(plaintext), &raw, nil); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	armored, err := armor.EncodeBytes(raw.Bytes())
	if err != nil {
		t.Fatalf("armor encode: %v", err)
	}

	// Buffered so the progress sends from the worker cannot block.
	ch := make(chan progressTickMsg, 256)

	got, corrected, err := runTextDecrypt(armored, []byte(oneEditAway()), ch)
	if err != nil {
		t.Fatalf("runTextDecrypt with a one-character typo = %v, want success", err)
	}
	if got != plaintext {
		t.Errorf("decrypted %q, want %q", got, plaintext)
	}
	if corrected != repairableSecret {
		t.Errorf("corrected secret = %q, want %q", corrected, repairableSecret)
	}
}

func TestRunTextDecryptReportsNoCorrectionOnSuccess(t *testing.T) {
	const plaintext = "clean run"

	var raw bytes.Buffer
	if err := cipherforge.NewEncrypter([]byte(repairableSecret)).
		Encrypt(strings.NewReader(plaintext), &raw, nil); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	armored, err := armor.EncodeBytes(raw.Bytes())
	if err != nil {
		t.Fatalf("armor encode: %v", err)
	}

	ch := make(chan progressTickMsg, 256)

	got, corrected, err := runTextDecrypt(armored, []byte(repairableSecret), ch)
	if err != nil {
		t.Fatalf("runTextDecrypt = %v, want success", err)
	}
	if got != plaintext {
		t.Errorf("decrypted %q, want %q", got, plaintext)
	}
	if corrected != "" {
		t.Errorf("corrected secret = %q, want empty for an exact secret", corrected)
	}
}

func TestRunTextDecryptFailsWhenNoCorrectionExists(t *testing.T) {
	var raw bytes.Buffer
	if err := cipherforge.NewEncrypter([]byte(repairableSecret)).
		Encrypt(strings.NewReader("payload"), &raw, nil); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	armored, err := armor.EncodeBytes(raw.Bytes())
	if err != nil {
		t.Fatalf("armor encode: %v", err)
	}

	ch := make(chan progressTickMsg, 256)

	// A different key: outside the supported single-edit search.
	unrelated := strings.Repeat("Z", crypto.SecretLength)
	got, corrected, err := runTextDecrypt(armored, []byte(unrelated), ch)
	if err == nil {
		t.Fatal("expected decryption with an unrelated secret to fail")
	}
	if got != "" || corrected != "" {
		t.Errorf("failed decryption returned (%q, %q), want empty results", got, corrected)
	}
}
