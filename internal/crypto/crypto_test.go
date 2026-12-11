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

func TestGenerateSecretShape(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}

	if len(secret) != SecretLength {
		t.Fatalf("len(secret) = %d, want %d", len(secret), SecretLength)
	}
	if strings.ContainsRune(string(secret), '-') {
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

// TestUppercaseTypedSecret covers the only input normalisation that remains:
// typed secrets are uppercased so case never gets in the way.
func TestUppercaseTypedSecret(t *testing.T) {
	cases := []struct{ in, want string }{
		{"k7m2p9qx4", "K7M2P9QX4"},
		{"K7M2P9QX4", "K7M2P9QX4"},
		{"pass phrase with spaces", "PASS PHRASE WITH SPACES"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := string(UppercaseTypedSecret([]byte(tc.in))); got != tc.want {
			t.Errorf("UppercaseTypedSecret(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
