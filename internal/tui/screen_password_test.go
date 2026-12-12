package tui

import (
	"bytes"
	"strings"
	"testing"

	"github.com/vilshansen/cipherforge-go/internal/crypto"
)

// passwordTestKey is a fixed key and passwordTestDisplay its printable form.
var (
	passwordTestKey     = []byte("0123456789abcdef0123456789abcdef")
	passwordTestDisplay = crypto.EncodeSecret(passwordTestKey)
)

// TestConfirmPasswordDecodesTypedSecret covers the entry path: the printable
// secret is decoded back into the key before use.
func TestConfirmPasswordDecodesTypedSecret(t *testing.T) {
	m := Model{
		workflow: workflow{
			operation: "decrypt",
			textMode:  true,
		},
		passwordEntry: NewPasswordModel("decrypt", "text input"),
	}
	m.passwordEntry.passwordInput.SetValue(passwordTestDisplay)

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if !bytes.Equal(nm.password, passwordTestKey) {
		t.Errorf("password = %x, want %x", nm.password, passwordTestKey)
	}
}

// TestConfirmPasswordAcceptsSecretWithoutDashes covers the separator-optional
// rule: the dashes are display formatting, not part of the key.
func TestConfirmPasswordAcceptsSecretWithoutDashes(t *testing.T) {
	m := Model{
		workflow: workflow{
			operation: "decrypt",
			textMode:  true,
		},
		passwordEntry: NewPasswordModel("decrypt", "text input"),
	}
	m.passwordEntry.passwordInput.SetValue(strings.ReplaceAll(passwordTestDisplay, "-", ""))

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if !bytes.Equal(nm.password, passwordTestKey) {
		t.Errorf("password = %x, want %x", nm.password, passwordTestKey)
	}
}

// TestConfirmPasswordRejectsInvalidSecret covers a paste that is not RFC 4648
// base64: the user stays on the screen and nothing is used as a key.
func TestConfirmPasswordRejectsInvalidSecret(t *testing.T) {
	m := Model{
		screen: ScreenPassword,
		workflow: workflow{
			operation: "decrypt",
			textMode:  true,
		},
		passwordEntry: NewPasswordModel("decrypt", "text input"),
	}
	m.passwordEntry.passwordInput.SetValue("not a secret")

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if nm.password != nil {
		t.Errorf("password = %x, want nil for invalid input", nm.password)
	}
	if nm.passwordEntry.retryMsg == "" {
		t.Error("an invalid secret should show a retry message")
	}
	if nm.screen != ScreenPassword {
		t.Errorf("screen = %v, want ScreenPassword", nm.screen)
	}
}

// TestConfirmPasswordEncryptDisplaysEncodedKey checks the two forms on the
// encryption path: the user sees the encoded secret, and the key is the decoded
// bytes.
func TestConfirmPasswordEncryptDisplaysEncodedKey(t *testing.T) {
	m := Model{
		workflow: workflow{
			operation: "encrypt",
			textMode:  true,
		},
		passwordEntry: NewPasswordModel("encrypt", "text input"),
	}

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if len(nm.password) != crypto.SecretLength {
		t.Errorf("key length = %d, want %d bytes", len(nm.password), crypto.SecretLength)
	}
	if count := strings.Count(nm.genPassword, string(crypto.SecretSeparator)); count != 12 {
		t.Errorf("displayed secret has %d separators, want 12: %q", count, nm.genPassword)
	}
	decoded, err := crypto.DecodeSecret(nm.genPassword)
	if err != nil {
		t.Fatalf("displayed secret does not decode: %v", err)
	}
	if !bytes.Equal(decoded, nm.password) {
		t.Errorf("displayed secret decodes to %x, key is %x", decoded, nm.password)
	}
}
