// Package format defines the on-disk layout of .cfo files and provides
// serialization/deserialization helpers for the binary format.
//
// # Go Language Notes for Java Developers
//
//   - Go structs are like Java records or POJOs — value types that group
//     named fields. Unlike Java, Go structs are value types (copied on
//     assignment), not reference types. Use `&T{}` for a pointer, like
//     Java's `new T()`.
//
//   - Go interfaces (io.Reader, io.Writer) are satisfied implicitly.
//     Any type with a `Read([]byte) (int, error)` method is an io.Reader.
//     This is like Java's `implements` but without declaring it.
//     Both *os.File and *bytes.Buffer satisfy io.Reader and io.Writer.
//
//   - `const` in Go can declare multiple constants in a block. The type
//     is inferred from usage (untyped constants) or explicitly stated.
//
//   - Go arrays are fixed-size: `[8]byte` is an 8-byte array (value type).
//     Slices are dynamic: `[]byte` is a view into an array (reference type).
//     To get a slice from an array: `arr[:]` — creates a slice over the
//     entire array.
//
//   - `binary.BigEndian.PutUint64(buf[:], v)` writes a uint64 in big-endian
//     byte order (like Java's ByteBuffer.putLong() with BIG_ENDIAN order).
//     The `buf[:]` converts the fixed-size array to a slice.
//
//   - Error wrapping: `fmt.Errorf("...: %w", err)` wraps an existing error
//     with additional context. Callers can use `errors.Is()` or
//     `errors.As()` to unwrap (like Java's `getCause()` on exceptions,
//     but checked at the call site).
//
//   - Go has no enums. Constants are the closest equivalent, but they are
//     just integer or string literals — no type safety. The format version
//     constants and context strings in this file are examples of this pattern.
package format

import (
	"encoding/binary" // Like Java's ByteBuffer for byte-order-aware I/O
	"fmt"
	"io"
)

// File format constants. In Go, constants in a `const` block can be typed
// or untyped. Untyped constants (like Magic) have unlimited precision and
// can be assigned to any compatible type. Typed constants (like FileVersion
// with uint32) restrict usage.
const (
	// Magic is the 9-byte file signature: "\xC1PHRF0RGE" — "Cipherforge"
	// with a non-ASCII leading byte to avoid false positives.
	// Go strings can contain arbitrary bytes, including \x00.
	Magic     = "\xC1\x50\x48\x52\x46\x30\x52\x47\x45"
	MagicSize = 9

	// FileVersion is the current format version (v8). Stored as uint32
	// big-endian in the file header.
	//
	// v8 is a clean break: it changes the key-commitment key (a dedicated
	// third HKDF output instead of encKey) and binds each segment's AAD to the
	// file salt. A v8 decoder accepts v8 only; v7 files are rejected.
	FileVersion = uint32(8)

	VersionSize     = 4  // uint32 = 4 bytes
	SuiteSize       = 1  // algorithm suite identifier
	FlagsSize       = 1  // reserved flags; must be zero
	SaltSize        = 16 // HKDF salt = 128 bits
	NoncePrefixSize = 4  // random prefix for the 12-byte AES-GCM nonce
	HMACSize        = 32 // HMAC-SHA256 output = 256 bits

	AESGCM256Suite = byte(1)

	// KeyCommitSize is the size of the key-commitment tag appended to the
	// trailer. The tag is HMAC-SHA256(encKey, context || fileSalt).
	KeyCommitSize = 32

	// TrailerSize is the trailer size: segmentCount (8) + HMAC (32) +
	// keyCommitTag (32) = 72 bytes.
	TrailerSize = 8 + HMACSize + KeyCommitSize

	SegmentSize = 1048576 // 1 MiB (2^20 bytes)

	// AADSize is the size of the per-segment associated data in v8:
	// segment index (8) + plaintext length (8) + file salt (16).
	//
	// v8 adds the file salt so a segment is bound to the file it belongs to,
	// not merely to its position and length. That is defence in depth: file
	// keys are already per-file, so segments from another file never
	// authenticate in the first place.
	AADSize = 8 + 8 + SaltSize

	// HeaderSize is the full v8 header size:
	//   magic(9) + version(4) + suite(1) + flags(1) + salt(16) +
	//   nonce prefix(4) = 35 bytes.
	//
	// v8 has no KDF parameters in the header: the secret is always a
	// generated high-entropy value, so there is no Argon2 block to carry.
	HeaderSize = MagicSize + VersionSize + SuiteSize + FlagsSize + SaltSize + NoncePrefixSize

	// MaxSegments bounds the segment count the decoder will accept.
	//
	// Each segment consumes exactly one AES-GCM invocation under the file key,
	// and NIST SP 800-38D (section 8.3) requires an implementation to limit
	// the number of invocations per key to 2^32. A conforming encoder can
	// never reach this bound in practice — at the 1 MiB segment size it would
	// mean a plaintext larger than 4 PiB — so the check only ever rejects
	// crafted or corrupt files.
	MaxSegments = uint64(1) << 32

	// HKDF and HMAC context strings for domain separation.
	// These are ASCII strings used as info/salt parameters in HKDF and as
	// HMAC message prefixes. The versions in these strings track the derived
	// key material, so they must change whenever the derivation does.
	//
	// Java note: Go strings are UTF-8 encoded and immutable (like Java strings).
	// Converting a string to a []byte allocates a new byte slice.
	TrailerHMACContext = "cipherforge-trailer-hmac-v8-aes256-gcm"
	FileKeyContext     = "cipherforge-file-key-v3"
	KeyCommitContext   = "cipherforge-commitment-v3"
)

// WriteUint64 writes a 64-bit unsigned integer in big-endian byte order.
//
// Java equivalent:
//
//	var buf = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN);
//	buf.putLong(v);
//	w.write(buf.array());
//
// The `var buf [8]byte` allocates on the stack (fixed-size array).
// `buf[:]` creates a slice view over the entire array.
// `binary.BigEndian.PutUint64` is like Java's ByteBuffer.putLong().
func WriteUint64(w io.Writer, v uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	if _, err := w.Write(buf[:]); err != nil {
		return fmt.Errorf("write uint64: %w", err)
	}
	return nil
}

// WriteUint32 writes a 32-bit unsigned integer in big-endian byte order.
func WriteUint32(w io.Writer, v uint32) error {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	if _, err := w.Write(buf[:]); err != nil {
		return fmt.Errorf("write uint32: %w", err)
	}
	return nil
}

// ReadUint64 reads a 64-bit unsigned integer in big-endian byte order.
func ReadUint64(r io.Reader) (uint64, error) {
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, fmt.Errorf("read uint64: %w", err)
	}
	return binary.BigEndian.Uint64(buf[:]), nil
}

// ReadUint32 reads a 32-bit unsigned integer in big-endian byte order.
func ReadUint32(r io.Reader) (uint32, error) {
	var buf [4]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, fmt.Errorf("read uint32: %w", err)
	}
	return binary.BigEndian.Uint32(buf[:]), nil
}
