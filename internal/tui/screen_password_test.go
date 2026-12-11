package tui

import (
	"strings"
	"testing"

	"github.com/vilshansen/cipherforge-go/internal/crypto"
)

// TestConfirmPasswordUppercasesTypedSecret covers the case-insensitive entry
// rule: generated secrets are uppercase, so typing one in lowercase must work.
func TestConfirmPasswordUppercasesTypedSecret(t *testing.T) {
	m := Model{
		operation:     "decrypt",
		textMode:      true,
		passwordEntry: NewPasswordModel("decrypt", "text input"),
	}
	m.passwordEntry.passwordInput.SetValue("7qk2-9xz4-rt6h-n3vw")

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if want := "7QK2-9XZ4-RT6H-N3VW"; string(nm.password) != want {
		t.Errorf("password = %q, want the uppercased %q", nm.password, want)
	}
}

// TestConfirmPasswordKeepsUppercase covers the normal path: an already
// uppercase secret is unchanged.
func TestConfirmPasswordKeepsUppercase(t *testing.T) {
	m := Model{
		operation:     "decrypt",
		textMode:      true,
		passwordEntry: NewPasswordModel("decrypt", "text input"),
	}
	const secret = "7QK2-9XZ4-RT6H-N3VW"
	m.passwordEntry.passwordInput.SetValue(secret)

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if string(nm.password) != secret {
		t.Errorf("password = %q, want unchanged %q", nm.password, secret)
	}
}

// TestConfirmPasswordEncryptUsesTheSecretAsDisplayed checks that the key is the
// secret exactly as generated: there is no alternate key form.
func TestConfirmPasswordEncryptUsesTheSecretAsDisplayed(t *testing.T) {
	m := Model{
		operation:     "encrypt",
		textMode:      true,
		passwordEntry: NewPasswordModel("encrypt", "text input"),
	}

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if len(nm.genPassword) != crypto.SecretLength {
		t.Errorf("displayed secret length = %d, want %d", len(nm.genPassword), crypto.SecretLength)
	}
	if strings.ContainsRune(nm.genPassword, '-') {
		t.Errorf("displayed secret contains a separator: %q", nm.genPassword)
	}
	if string(nm.password) != nm.genPassword {
		t.Errorf("key %q differs from the displayed secret %q", nm.password, nm.genPassword)
	}
}
