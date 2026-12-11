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

// TestConfirmPasswordAcceptsSecretWithoutDashes covers the dash-optional entry
// rule: the separators are cosmetic, so a secret typed without them works.
func TestConfirmPasswordAcceptsSecretWithoutDashes(t *testing.T) {
	const want = "7QK2-9XZ4-RT6H-N3VW-8BDF-5GJ2-MNPQ-RSTU-VWXY-Z345-678M-NPQR-STUV"
	const undashed = "7QK29XZ4RT6HN3VW8BDF5GJ2MNPQRSTUVWXYZ345678MNPQRSTUV"

	m := Model{
		operation:     "decrypt",
		textMode:      true,
		passwordEntry: NewPasswordModel("decrypt", "text input"),
	}
	m.passwordEntry.passwordInput.SetValue(undashed)

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if string(nm.password) != want {
		t.Errorf("password = %q, want the regrouped %q", nm.password, want)
	}
}

// TestConfirmPasswordEncryptSeparatesDisplayAndKey covers the two forms on the
// encryption path: the user is shown the separator-free secret, while the key
// used for derivation carries the separators for compatibility.
func TestConfirmPasswordEncryptSeparatesDisplayAndKey(t *testing.T) {
	m := Model{
		operation:     "encrypt",
		textMode:      true,
		passwordEntry: NewPasswordModel("encrypt", "text input"),
	}

	got, _ := m.confirmPassword()
	nm := got.(Model)

	if len(nm.genPassword) != crypto.SecretDisplayLength {
		t.Errorf("displayed secret length = %d, want %d", len(nm.genPassword), crypto.SecretDisplayLength)
	}
	if strings.ContainsRune(nm.genPassword, crypto.SecretSeparator) {
		t.Errorf("displayed secret contains a separator: %q", nm.genPassword)
	}
	if string(crypto.DisplaySecret(nm.password)) != nm.genPassword {
		t.Errorf("key form %q does not correspond to display form %q", nm.password, nm.genPassword)
	}
}
