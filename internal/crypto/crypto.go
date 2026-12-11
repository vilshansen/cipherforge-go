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
	"fmt"
	"io"
	"math/big"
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
	// material (SecretDisplayLength bytes, ~258 bits). Because DeriveKeys uses
	// HKDF rather than a password KDF, anything below this floor would produce
	// a file that falls to offline guessing in seconds.
	MinSecretLength = 32

	// CharacterPool is the set of unambiguous characters for secret generation:
	// digits 2-9 and uppercase A-Z minus I, L and O. It excludes 0, 1, I, L and
	// O, i.e. both members of each confusable pair (0/O, 1/I, 1/L), so a secret
	// can be read aloud or transcribed without ambiguity.
	//
	// 31 symbols, log2(31) ≈ 4.954 bits each.
	CharacterPool = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

	// SecretLength is the number of random characters in a generated secret.
	//
	// 52 characters over the 31-symbol pool carry 52 × log2(31) ≈ 257.6 bits,
	// which clears the 256-bit strength of the encryption key. It is the
	// smallest such count: 51 characters would be ≈252.7 bits. 52 divides
	// evenly by SecretGroupSize, so the displayed secret has no ragged tail.
	SecretLength = 52

	// SecretGroupSize is the number of characters between separators in the
	// canonical key form of a generated secret. The secret handed to the user
	// has no separators at all (so it is a single, easy-to-copy string); the
	// separators exist only in the key form that recognising separator-less
	// input rebuilds.
	SecretGroupSize = 4

	// SecretSeparator separates the character groups of the canonical key form.
	// It is part of that form: callers that use it must use it exactly. The
	// displayed secret never contains it.
	SecretSeparator = '-'

	// SecretDisplayLength is the length of a generated secret as displayed:
	// SecretLength characters and no separators.
	SecretDisplayLength = SecretLength
)

// DeriveKeys derives three independent 32-byte keys directly from the generated
// secret and file-specific salt using HKDF-SHA256 (RFC 5869):
//
//	raw[0:32]   encKey    — AES-256-GCM
//	raw[32:64]  macKey    — trailer HMAC
//	raw[64:96]  commitKey — key-commitment HMAC
//
// HKDF is a key-expansion function, not a password-stretching function. It is
// the right primitive here only because secret is generated 262-bit random
// material; never pass a user-chosen passphrase, because doing so removes all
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

// GenerateSecret generates a new encryption secret: SecretLength random
// characters from CharacterPool, with no separators, so it can be copied and
// pasted as one string.
//
// The returned slice is the secret exactly as the user receives it. Callers
// pass it through SecretForKey before deriving keys: the key form carries the
// display separators, so secrets issued by older versions and files they
// encrypted keep working. The caller owns the slice and must zero it with
// ZeroBytes when done.
func GenerateSecret() ([]byte, error) {
	raw, err := GenerateSecurePassword(SecretLength, CharacterPool)
	if err != nil {
		return nil, err
	}
	MlockBytes(raw)
	return raw, nil
}

// GroupSecret inserts SecretSeparator between every SecretGroupSize characters
// of secret, so a long secret can be read aloud or transcribed without losing
// one's place. The separators become part of the returned secret: callers use
// exactly what they display, so the grouping and the key material never diverge.
func GroupSecret(secret []byte) []byte {
	return groupBytes(secret, SecretGroupSize)
}

// groupBytes is GroupSecret with an explicit group size. It also reproduces the
// 53-character/groups-of-five form used by v8.0.0, so older secrets can be
// recognised when they are entered without their separators.
func groupBytes(secret []byte, size int) []byte {
	if size <= 0 || len(secret) <= size {
		return secret
	}

	grouped := make([]byte, 0, len(secret)+len(secret)/size)
	for i, c := range secret {
		if i > 0 && i%size == 0 {
			grouped = append(grouped, SecretSeparator)
		}
		grouped = append(grouped, c)
	}
	return grouped
}

// CanonicalSecret returns the canonical stored form of a secret that has the
// shape of a generated one: uppercased, with separators removed and re-inserted
// in the standard groups. The input may include the separators or omit them, so
// nobody has to type the dashes.
//
// Both the current 52-character format and the 53-character format used by
// v8.0.0 are recognised, so the secret from either version decrypts.
//
// ok is false when s does not look like a generated secret (a passphrase, a
// secret from another tool, a value with spaces or punctuation). Callers must
// then use s unchanged, which keeps case-sensitive passphrases working.
func CanonicalSecret(s []byte) (canonical []byte, ok bool) {
	base := make([]byte, 0, len(s))
	for _, c := range s {
		if c == SecretSeparator {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		base = append(base, c)
	}

	var group int
	switch len(base) {
	case SecretLength:
		group = SecretGroupSize
	case 53:
		// v8.0.0 generated 53 characters shown in groups of five.
		group = 5
	default:
		return nil, false
	}
	for _, c := range base {
		if !strings.ContainsRune(CharacterPool, rune(c)) {
			return nil, false
		}
	}
	return groupBytes(base, group), true
}

// NormalizeTypedSecret prepares an interactively typed secret for use. A
// secret shaped like a generated one is canonicalised: uppercased and grouped,
// with the separators optional. Anything else is only uppercased, which is what
// typed input has always done, so case never gets in the way.
func NormalizeTypedSecret(secret []byte) []byte {
	if canonical, ok := CanonicalSecret(secret); ok {
		return canonical
	}
	return uppercaseASCII(secret)
}

// DisplaySecret returns the user-facing form of a secret: the characters with
// the display separators removed. It only rewrites generated-secret shapes, so
// a passphrase containing a hyphen is returned untouched. Generated secrets are
// already handed out in this form; it is used for a repaired secret, which the
// library returns in canonical key form.
func DisplaySecret(secret []byte) []byte {
	if _, ok := CanonicalSecret(secret); !ok {
		return secret
	}
	out := make([]byte, 0, len(secret))
	for _, c := range secret {
		if c != SecretSeparator {
			out = append(out, c)
		}
	}
	return out
}

// SecretForKey returns the canonical key form of a generated secret: the same
// characters with the standard separators. A value that is not shaped like a
// generated secret is returned unchanged, so a passphrase keeps its exact bytes.
func SecretForKey(secret []byte) []byte {
	if canonical, ok := CanonicalSecret(secret); ok {
		return canonical
	}
	return secret
}

// uppercaseASCII returns an ASCII-uppercased copy of s.
func uppercaseASCII(s []byte) []byte {
	out := make([]byte, len(s))
	for i, c := range s {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// randRead reads n cryptographically secure random bytes.
func randRead(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// GenerateSecurePassword generates a cryptographically secure, random password
// from the given character pool using rejection sampling via crypto/rand.Int
// to avoid modulo bias. The password is returned as []byte so it can be zeroed
// after use.
func GenerateSecurePassword(length int, pool string) ([]byte, error) {
	if length <= 0 {
		return nil, fmt.Errorf("length must be positive")
	}

	limit := big.NewInt(int64(len(pool)))
	password := make([]byte, 0, length)

	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("failed to read random byte: %w", err)
		}
		password = append(password, pool[n.Int64()])
	}

	MlockBytes(password)
	return password, nil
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
