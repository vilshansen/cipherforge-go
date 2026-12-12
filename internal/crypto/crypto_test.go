package crypto

import (
	"bytes"
	"strings"
	"testing"
)

// testKey is a fixed 32-byte key used to make encodings reproducible.
var testKey = []byte("0123456789abcdef0123456789abcdef")

// testEncoded is testKey in printable form: RFC 4648 base64 in groups of four.
const testEncoded = "MDEy-MzQ1-Njc4-OWFi-Y2Rl-ZjAx-MjM0-NTY3-ODlh-YmNk-ZWY="

func TestGenerateSecretIsRandomKey(t *testing.T) {
	key, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}
	if len(key) != SecretLength {
		t.Fatalf("len(secret) = %d, want %d", len(key), SecretLength)
	}
	if bytes.Equal(key, make([]byte, SecretLength)) {
		t.Error("generated key is all zeros")
	}

	other, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}
	if bytes.Equal(key, other) {
		t.Error("GenerateSecret() should produce a different key each call")
	}
}

func TestEncodeSecret(t *testing.T) {
	got := EncodeSecret(testKey)
	if got != testEncoded {
		t.Errorf("EncodeSecret() = %q, want %q", got, testEncoded)
	}
	// 44 base64 characters in eleven groups of four: 44 + 10 separators.
	if len(got) != 54 {
		t.Errorf("encoded length = %d, want 54", len(got))
	}
	groups := strings.Split(got, string(SecretSeparator))
	if len(groups) != 11 {
		t.Fatalf("got %d groups, want 11", len(groups))
	}
	for i, group := range groups {
		if len(group) != SecretGroupSize {
			t.Errorf("group %d = %q, want %d characters", i, group, SecretGroupSize)
		}
	}
}

func TestDecodeSecret(t *testing.T) {
	accepted := []string{
		testEncoded,                                                      // as displayed
		strings.ReplaceAll(testEncoded, "-", ""),                         // separators omitted
		strings.ReplaceAll(testEncoded, "-", " "),                        // spaces instead
		"\n" + testEncoded + "\r\n",                                      // surrounding whitespace
		strings.TrimRight(strings.ReplaceAll(testEncoded, "-", ""), "="), // unpadded
	}
	for _, in := range accepted {
		key, err := DecodeSecret(in)
		if err != nil {
			t.Errorf("DecodeSecret(%q) error = %v", in, err)
			continue
		}
		if !bytes.Equal(key, testKey) {
			t.Errorf("DecodeSecret(%q) = %x, want %x", in, key, testKey)
		}
	}

	for _, in := range []string{"", "   ", "not base64!", "%%%%", "not a secret", "AAAA"} {
		if _, err := DecodeSecret(in); err == nil {
			t.Errorf("DecodeSecret(%q) accepted an invalid secret", in)
		}
	}
}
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
