// Package crypto provides cryptographic primitives for Cipherforge: key
// derivation (HKDF), random generation, and sensitive-memory
// management.
//
// # Memory Security Limitations
//
// This package makes a best-effort attempt to protect key material in memory
// via mlock (to prevent swapping) and ZeroBytes (to overwrite secrets after
// use). However, Go's garbage collector may copy heap-allocated byte slices
// during compaction, leaving residual copies in freed memory that cannot be
// zeroed by application code. Callers requiring stronger memory-residency
// guarantees should consider a C or Rust implementation where allocations
// can be pinned and page-protected.
package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"io"
	"runtime"
	"strings"

	"github.com/vilshansen/cipherforge-go/internal/format"
	"golang.org/x/crypto/hkdf"
)

// RandReader returns the source of cryptographically secure random bytes.
func RandReader() io.Reader {
	return rand.Reader
}

const (
	SaltSize = 16 // 128-bit salt

	// MinSecretLength is the smallest secret accepted when encrypting.
	//
	// It is a guard rail against the misuse of treating a short passphrase as
	// key material, not an entropy measurement: a long password is still a
	// password. The real requirement is that the secret is generated random
	// material (SecretLength bytes, 256 bits). Because DeriveKeys uses HKDF
	// rather than a password KDF, anything below this floor would produce a
	// file that falls to offline guessing in seconds.
	MinSecretLength = 32

	// SecretLength is the size of a generated secret in bytes: 256 bits of
	// CSPRNG output, used directly as the HKDF input keying material.
	SecretLength = 32

	// SecretGroupSize is the number of encoded characters between separators in
	// the printable form of a secret.
	SecretGroupSize = 4

	// SecretSeparator separates the character groups of the printable form. It
	// is not part of the key: EncodeSecret inserts it and DecodeSecret strips it.
	SecretSeparator = '-'
)

// DeriveKeys derives three independent 32-byte keys directly from the generated
// secret and file-specific salt using HKDF-SHA256 (RFC 5869):
//
//	raw[0:32]   encKey    — AES-256-GCM
//	raw[32:64]  macKey    — trailer HMAC
//	raw[64:96]  commitKey — key-commitment HMAC
//
// HKDF is a key-expansion function, not a password-stretching function. It is
// the right primitive here only because secret is a generated 256-bit random
// key; never pass a user-chosen passphrase, because doing so removes all
// brute-force resistance (see MinSecretLength).
//
// The info string separates this derivation from any other use of the same
// secret. The three keys are independent 32-byte outputs of the same PRF
// stream: the split is by output position, not by the info parameter.
func DeriveKeys(secret, fileSalt []byte) (encKey, macKey, commitKey []byte) {
	return deriveKeys(secret, fileSalt, true)
}

// DeriveKeysUnlocked derives the same three keys without locking them in RAM.
//
// It exists for short-lived candidates: RepairSecret derives thousands of
// throwaway keys while searching single-edit variants of a secret, and locking
// each one costs syscalls (and pins pages) for keys that are wiped immediately.
// Callers must wipe the result with ZeroBytes; there is nothing to unlock.
func DeriveKeysUnlocked(secret, fileSalt []byte) (encKey, macKey, commitKey []byte) {
	return deriveKeys(secret, fileSalt, false)
}

// deriveKeys is the shared implementation; lock selects whether the resulting
// keys are pinned with MlockBytes.
func deriveKeys(secret, fileSalt []byte, lock bool) (encKey, macKey, commitKey []byte) {
	r := hkdf.New(sha256.New, secret, fileSalt, []byte(format.FileKeyContext))
	raw := make([]byte, 96)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, nil, nil
	}
	return splitKeyTriple(raw, lock)
}

// splitKeyTriple splits a 96-byte raw key into three independent 32-byte keys
// and wipes the intermediate buffer. The keys are mlock'd when lock is true.
func splitKeyTriple(raw []byte, lock bool) (encKey, macKey, commitKey []byte) {
	encKey = make([]byte, 32)
	macKey = make([]byte, 32)
	commitKey = make([]byte, 32)
	copy(encKey, raw[:32])
	copy(macKey, raw[32:64])
	copy(commitKey, raw[64:96])
	ZeroBytes(raw)
	if lock {
		MlockBytes(encKey)
		MlockBytes(macKey)
		MlockBytes(commitKey)
	}
	return
}

// GenerateSalt creates a 16-byte random salt for the KDF using crypto/rand.
func GenerateSalt() ([]byte, error) { return randRead(SaltSize) }

// GenerateSecret returns a fresh 256-bit key from the operating system CSPRNG.
//
// The returned slice is the key material used for key derivation; it is never
// shown to the user directly. EncodeSecret produces the printable form. The
// caller owns the slice and must zero it with ZeroBytes when done.
func GenerateSecret() ([]byte, error) {
	key := make([]byte, SecretLength)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to read random key: %w", err)
	}
	MlockBytes(key)
	return key, nil
}

// secretEncoding is RFC 4648 Base32 with the trailing '=' padding omitted. The
// decoder still accepts the padded form.
var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeSecret returns the printable form of a key: RFC 4648 Base32 with a
// separator every SecretGroupSize characters. The trailing padding is omitted,
// so a 32-byte key becomes 52 Base32 characters in thirteen groups of four — 64
// characters with the separators.
func EncodeSecret(key []byte) string {
	encoded := secretEncoding.EncodeToString(key)
	var b strings.Builder
	b.Grow(len(encoded) + len(encoded)/SecretGroupSize)
	for i := 0; i < len(encoded); i++ {
		if i > 0 && i%SecretGroupSize == 0 {
			b.WriteByte(SecretSeparator)
		}
		b.WriteByte(encoded[i])
	}
	return b.String()
}

// DecodeSecret parses the printable form back into the raw key bytes.
// Separators and whitespace are ignored. Padded and unpadded RFC 4648 Base32 are
// both accepted, but the result must be exactly SecretLength bytes: anything
// else is rejected rather than being used as key material.
func DecodeSecret(display string) ([]byte, error) {
	cleaned := make([]byte, 0, len(display))
	for i := 0; i < len(display); i++ {
		switch display[i] {
		case SecretSeparator, ' ', '\t', '\r', '\n':
			continue
		}
		cleaned = append(cleaned, display[i])
	}
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("secret is empty")
	}

	key, err := base32.StdEncoding.DecodeString(string(cleaned))
	if err != nil {
		// The printable form omits padding; accept that form too.
		raw, rawErr := secretEncoding.DecodeString(string(cleaned))
		if rawErr != nil {
			return nil, fmt.Errorf("secret is not valid RFC 4648 Base32: %w", err)
		}
		key = raw
	}
	if len(key) != SecretLength {
		return nil, fmt.Errorf("secret decodes to %d bytes, want a %d-byte key", len(key), SecretLength)
	}
	MlockBytes(key)
	return key, nil
}

// randRead reads n cryptographically secure random bytes.
func randRead(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// ZeroBytes overwrites the given byte slice with zeros.
//
// `runtime.KeepAlive(b)` prevents the compiler from optimizing the zeroing
// loop away as a dead store, since `b` is never read afterwards.
//
// Even with KeepAlive, Go's garbage collector may have already copied the
// underlying array during compaction, leaving residual secrets in old memory
// regions. This is a known limitation — see the package doc.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// WipeKey overwrites key material and then releases the page lock taken by
// MlockBytes, if any.
//
// Callers that received a key from DeriveKeys should use this instead of
// ZeroBytes: without the unlock, every derived key leaves its page pinned for
// the lifetime of the process. During a RepairSecret search that is thousands
// of pages that are never returned to the OS.
func WipeKey(b []byte) {
	ZeroBytes(b)
	MunlockBytes(b)
}
