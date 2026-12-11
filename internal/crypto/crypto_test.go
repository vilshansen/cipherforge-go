package crypto

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func TestGenerateSalt(t *testing.T) {
	got, err := GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt() error = %v", err)
	}
	if len(got) != SaltSize {
		t.Errorf("GenerateSalt() length = %d, want %d", len(got), SaltSize)
	}
	salt2, _ := GenerateSalt()
	if bytes.Equal(got, salt2) {
		t.Error("GenerateSalt() should produce unique salts")
	}
}

func TestGenerateSecurePassword(t *testing.T) {
	tests := []struct {
		name        string
		length      int
		wantErr     bool
		errContains string
	}{
		{name: "valid length 44", length: 44, wantErr: false},
		{name: "valid length 10", length: 10, wantErr: false},
		{name: "valid length 1", length: 1, wantErr: false},
		{name: "zero length", length: 0, wantErr: true, errContains: "length must be positive"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := GenerateSecurePassword(tt.length, CharacterPool)
			if (err != nil) != tt.wantErr {
				t.Errorf("GenerateSecurePassword() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				if err != nil && tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("error %q should contain %q", err.Error(), tt.errContains)
				}
				return
			}

			if len(got) != tt.length {
				t.Errorf("GenerateSecurePassword() length = %d, want %d", len(got), tt.length)
			}

			// Every character must be from the pool.
			for i, c := range got {
				if !strings.ContainsRune(CharacterPool, rune(c)) {
					t.Errorf("character at index %d (%q) is not in the character pool", i, c)
				}
			}

			// A second draw should differ from the first. Short outputs can
			// collide by chance (two 1-character secrets match with probability
			// 1/31, so a single comparison fails about 3.2% of runs), so try
			// several draws and require that at least one differs. A generator
			// that returned a constant would still fail.
			differed := false
			for i := 0; i < 8; i++ {
				got2, err := GenerateSecurePassword(tt.length, CharacterPool)
				if err != nil {
					t.Fatalf("GenerateSecurePassword() error = %v", err)
				}
				if !bytes.Equal(got, got2) {
					differed = true
					break
				}
			}
			if !differed {
				t.Errorf("8 successive %d-character passwords all matched; the generator looks deterministic", tt.length)
			}
		})
	}
}

func TestZeroBytes(t *testing.T) {
	data := []byte{0xFF, 0xFE, 0xFD}
	ZeroBytes(data)
	for i, b := range data {
		if b != 0 {
			t.Errorf("Byte at index %d not zeroed", i)
		}
	}
}

func TestMlockBytes(t *testing.T) {
	data := []byte{0xDE, 0xAD}
	MlockBytes(data)
	if data[0] != 0xDE || data[1] != 0xAD {
		t.Error("MlockBytes modified data")
	}
}

func TestDeriveKeys(t *testing.T) {
	secret := []byte("generated-secret")
	salt := []byte("test-salt-12345678")

	encKey, macKey, commitKey := DeriveKeys(secret, salt)
	if len(encKey) != 32 || len(macKey) != 32 || len(commitKey) != 32 {
		t.Fatal("derived keys must be 32 bytes")
	}
	if bytes.Equal(encKey, macKey) || bytes.Equal(encKey, commitKey) || bytes.Equal(macKey, commitKey) {
		t.Fatal("the three derived keys must be distinct")
	}

	encKey2, macKey2, commitKey2 := DeriveKeys(secret, salt)
	if !bytes.Equal(encKey, encKey2) || !bytes.Equal(macKey, macKey2) || !bytes.Equal(commitKey, commitKey2) {
		t.Fatal("DeriveKeys not deterministic")
	}

	encKey3, macKey3, commitKey3 := DeriveKeys(secret, []byte("different-salt-1234"))
	if bytes.Equal(encKey, encKey3) || bytes.Equal(macKey, macKey3) || bytes.Equal(commitKey, commitKey3) {
		t.Fatal("different salts must produce different keys")
	}
}

func TestRandReader(t *testing.T) {
	r := RandReader()
	if r == nil {
		t.Error("RandReader returned nil")
	}
}

func TestGroupSecret(t *testing.T) {
	// 63 characters ▒ 15 separators.
	raw := []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!")
	want := "abcd-efgh-ijkl-mnop-qrst-uvwx-yzAB-CDEF-GHIJ-KLMN-OPQR-STUV-WXYZ-0123-4567-89!"

	if got := string(GroupSecret(raw)); got != want {
		t.Errorf("GroupSecret() = %q, want %q", got, want)
	}
}

func TestGroupSecretLeavesShortInputAlone(t *testing.T) {
	// Anything at or below one group is returned unchanged: no leading,
	// trailing, or duplicate separators.
	for _, in := range []string{"", "a", "abc", "abcd"} {
		if got := string(GroupSecret([]byte(in))); got != in {
			t.Errorf("GroupSecret(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestSecretLengthPreservesEntropy(t *testing.T) {
	bitsPerChar := math.Log2(float64(len(CharacterPool)))

	// The secret must clear the 256-bit strength of the encryption key, and it
	// should not be longer than necessary.
	got := float64(SecretLength) * bitsPerChar
	if got < 256 {
		t.Errorf("SecretLength = %d gives %.1f bits, want at least 256", SecretLength, got)
	}
	if smaller := float64(SecretLength-1) * bitsPerChar; smaller >= 256 {
		t.Errorf("%d characters give %.1f bits; SecretLength is not minimal", SecretLength-1, smaller)
	}
}

// canonicalSecret is the current 52-character format, displayed.
const canonicalSecret = "7QK2-9XZ4-RT6H-N3VW-8BDF-5GJ2-MNPQ-RSTU-VWXY-Z345-678M-NPQR-STUV"

// legacySecret is the 53-character format released in v8.0.0.
const legacySecret = "K7M2P-9QX4R-TZ6HN-3VW8B-DF5GJ-2MNPQ-RSTUV-WXYZ3-45678-9ABCD-EFG"

// withoutSeparators removes the display separators from a secret.
func withoutSeparators(s string) string {
	return strings.ReplaceAll(s, string(SecretSeparator), "")
}

func TestCanonicalSecret(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"current format with separators", canonicalSecret, canonicalSecret, true},
		{"current format without separators", withoutSeparators(canonicalSecret), canonicalSecret, true},
		{"current format lowercase", strings.ToLower(withoutSeparators(canonicalSecret)), canonicalSecret, true},
		{"current format lowercase with separators", strings.ToLower(canonicalSecret), canonicalSecret, true},
		{"v8.0.0 format with separators", legacySecret, legacySecret, true},
		{"v8.0.0 format without separators", withoutSeparators(legacySecret), legacySecret, true},
		// Not generated-secret shaped: these must be left alone.
		{"passphrase with spaces", "correct horse battery staple correct horse", "", false},
		{"too short", "7QK2-9XZ4", "", false},
		{"outside the pool", strings.Repeat("A", 51) + "I", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := CanonicalSecret([]byte(tc.in))
			if ok != tc.ok {
				t.Fatalf("CanonicalSecret(%q) ok = %v, want %v", tc.in, ok, tc.ok)
			}
			if !tc.ok {
				if got != nil {
					t.Errorf("CanonicalSecret(%q) = %q, want nil when not a generated secret", tc.in, got)
				}
				return
			}
			if string(got) != tc.want {
				t.Errorf("CanonicalSecret(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	// The caller's buffer must not be mutated.
	in := []byte(withoutSeparators(canonicalSecret))
	orig := string(in)
	_, _ = CanonicalSecret(in)
	if string(in) != orig {
		t.Errorf("CanonicalSecret mutated its input: %q -> %q", orig, in)
	}
}

func TestNormalizeTypedSecret(t *testing.T) {
	cases := []struct{ name, in, want string }{
		// A generated secret: separators are optional and case is folded.
		{"without dashes", withoutSeparators(canonicalSecret), canonicalSecret},
		{"mixed case", strings.ToLower(canonicalSecret), canonicalSecret},
		// Anything else is uppercased but otherwise untouched, as before.
		{"short secret", "k7m2-9qx4", "K7M2-9QX4"},
		{"passphrase", "pass phrase with spaces", "PASS PHRASE WITH SPACES"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(NormalizeTypedSecret([]byte(tc.in))); got != tc.want {
				t.Errorf("NormalizeTypedSecret(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCharacterPoolIsUppercaseAndDigitsOnly(t *testing.T) {
	for _, c := range CharacterPool {
		upper := c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		if !upper && !digit {
			t.Errorf("CharacterPool contains %q; only uppercase letters and digits are allowed", c)
		}
	}
	// Both members of every confusable pair must be absent.
	for _, ambiguous := range []rune{'0', 'O', '1', 'I', 'L'} {
		if strings.ContainsRune(CharacterPool, ambiguous) {
			t.Errorf("CharacterPool contains ambiguous character %q", ambiguous)
		}
	}
}

func TestGenerateSecretIsSeparatorFree(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}

	if len(secret) != SecretDisplayLength {
		t.Fatalf("len(secret) = %d, want %d", len(secret), SecretDisplayLength)
	}
	if strings.ContainsRune(string(secret), SecretSeparator) {
		t.Errorf("generated secret contains a separator: %q", secret)
	}
	for _, c := range secret {
		if !strings.ContainsRune(CharacterPool, rune(c)) {
			t.Errorf("secret contains %q, which is outside CharacterPool", c)
		}
	}

	other, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}
	if bytes.Equal(secret, other) {
		t.Error("GenerateSecret() should produce a different secret each call")
	}
}

// TestWipeKeyZeroesBytes pins the observable part of WipeKey: the buffer is
// zeroed. The unlock half is best-effort and not observable from Go, but it must
// not panic or corrupt the buffer on a slice that was never locked.
func TestWipeKeyZeroesBytes(t *testing.T) {
	b := []byte("secret-key-material")
	MlockBytes(b)
	WipeKey(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d = %d after WipeKey, want 0", i, v)
		}
	}

	// A slice that was never locked (and an empty slice) must be safe too.
	unlocked := []byte("unlocked")
	WipeKey(unlocked)
	if unlocked[0] != 0 {
		t.Fatal("WipeKey did not zero an unlocked slice")
	}
	WipeKey(nil)
	WipeKey([]byte{})
}

// TestSecretForKeyAndDisplay covers the two forms: the display form handed to
// the user has no separators, and the key form restores them.
func TestSecretForKeyAndDisplay(t *testing.T) {
	base := []byte(withoutSeparators(canonicalSecret))
	if got := string(SecretForKey(base)); got != canonicalSecret {
		t.Errorf("SecretForKey(display form) = %q, want %q", got, canonicalSecret)
	}
	if got := string(SecretForKey([]byte(canonicalSecret))); got != canonicalSecret {
		t.Errorf("SecretForKey(key form) = %q, want unchanged %q", got, canonicalSecret)
	}
	if got := string(DisplaySecret([]byte(canonicalSecret))); got != string(base) {
		t.Errorf("DisplaySecret(key form) = %q, want %q", got, base)
	}

	// A passphrase is not generated-secret shaped and must pass through both
	// helpers untouched.
	const passphrase = "Mixed-Case passphrase with spaces !#?"
	if got := string(SecretForKey([]byte(passphrase))); got != passphrase {
		t.Errorf("SecretForKey(passphrase) = %q, want unchanged", got)
	}
	if got := string(DisplaySecret([]byte(passphrase))); got != passphrase {
		t.Errorf("DisplaySecret(passphrase) = %q, want unchanged", got)
	}
}
