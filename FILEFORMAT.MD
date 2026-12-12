# Cipherforge File Format

This is the authoritative specification for the current `.cfo` binary format,
version 9. The current release uses AES-256-GCM only.

v9 is a clean break. A v9 decoder accepts v9 files only: a file with any other
version is rejected with an "unsupported file version" error rather than guessed
at. v9 differs from v8 in two ways, both deliberate:

1. the **complete header** — magic, version, suite, flags, salt and nonce
   prefix — is authenticated by both the trailer HMAC and the key-commitment
   tag, so no header field can be changed without detection;
2. the per-segment **AAD is only the segment index**. The plaintext length is
   already authenticated by AES-GCM, and the salt is already the HKDF salt and
   is bound by the header authentication, so copying either into every segment
   added no security.

## Structure

All integers are unsigned and big-endian. A file contains a fixed header, zero
or more encrypted segments, and a fixed trailer.

```
HEADER (35 bytes) | PAYLOAD (variable) | TRAILER (72 bytes)
```

An empty file is therefore 107 bytes before any armor encoding.

## Header

| Offset | Length | Field |
|---:|---:|---|
| 0 | 9 | Magic: `C1 50 48 52 46 30 52 47 45` |
| 9 | 4 | Version: uint32, value `9` |
| 13 | 1 | Suite: value `1` = AES-256-GCM |
| 14 | 1 | Flags: must be zero |
| 15 | 16 | File salt, random |
| 31 | 4 | Nonce prefix, random |

The salt and nonce prefix are public. All 35 header bytes are authenticated by
the trailer as described below.

## Key Derivation

```
raw       = HKDF-SHA256(secret, fileSalt,
                        "cipherforge-file-key-v3", 96)
encKey    = raw[0:32]
macKey    = raw[32:64]
commitKey = raw[64:96]
```

HKDF-SHA256 is RFC 5869: `fileSalt` is the extract salt, the context string is
the expand info, and the three keys are independent 32-byte outputs of the same
pseudorandom stream. `encKey` is used by AES-256-GCM, `macKey` only for the
trailer HMAC, and `commitKey` only for the key-commitment tag. The file-key
context string is unchanged from v8 because key derivation itself did not
change.

HKDF does not stretch low-entropy input: `secret` must be generated random
material (the CLI generates a 32-byte key, 256 bits), never a passphrase.

## Payload

Each plaintext segment contains at most 1 MiB and is encoded as:

```
uint64_be(ciphertextLength) || ciphertext || 16-byte GCM tag
```

The length includes the tag. Valid lengths are at least 16 and at most
1,048,592 bytes. Segment `i` uses:

```
nonce_i = noncePrefix || uint64_be(i)
AAD_i   = uint64_be(i)
```

The nonce is the deterministic construction of NIST SP 800-38D §8.2.1.2: a
per-file fixed field followed by a unique invocation counter. It guarantees
unique nonces within the file, and a decoder must never substitute random
nonces or reset the counter.

The 8-byte AAD makes the segment's position an explicit part of the tag. The
plaintext length needs no AAD copy because GCM's GHASH input includes the
ciphertext length; the salt needs none because a different salt derives a
different key, and the trailer HMAC authenticates the salt itself.

## Trailer

The final 72 bytes are:

| Offset from EOF | Length | Field |
|---:|---:|---|
| -72 | 8 | Segment count |
| -64 | 32 | Trailer HMAC-SHA256 |
| -32 | 32 | Key-commitment HMAC-SHA256 |

Let `header` be the exact 35 header bytes above. The trailer HMAC is:

```
HMAC-SHA256(macKey,
  "cipherforge-trailer-hmac-v9-aes256-gcm" ||
  header ||
  uint64_be(segmentCount))
```

The key commitment is:

```
HMAC-SHA256(commitKey, "cipherforge-commitment-v4" || header)
```

The header input means magic, version, suite, flags, salt and nonce prefix are
all covered. The segment count is covered by the trailer HMAC. Because the
commitment is derived from a dedicated `commitKey`, a file cannot be made to
verify under two different secrets without an HMAC-SHA256 collision across
different keys.

The trailer is verified before payload processing. The payload reader is
limited to the bytes between the 35-byte header and the 72-byte trailer, so
extra bytes and inconsistent segment counts are rejected.

## Decryption Algorithm

1. Read the fixed 35-byte header.
2. Validate magic, version (must be 9), suite `1` and zero flags.
3. Derive `encKey`, `macKey`, and `commitKey` from the secret and salt.
4. Read the fixed trailer and verify the HMAC and key commitment with
   constant-time comparisons.
5. Seek to byte 35 and read exactly the payload region.
6. For each segment index, validate the length, derive its prefix/counter
   nonce, reconstruct the index AAD, and call AES-GCM `Open`.
7. Reject any unread payload bytes after the declared segment count.

## Security Notes

The format authenticates the complete header, metadata, segment ordering,
segment lengths, payload, file truncation, and segment appending. It does not
conceal file existence, output names, or the plaintext size — and that size is
**exact**, not approximate: each segment contributes a fixed 8-byte length
prefix plus a 16-byte tag, so
`plaintextLength = fileSize - 35 - 72 - 24 × segmentCount`.

Nonce uniqueness is mandatory for AES-GCM; the specified prefix/counter
construction provides it within each file key. The segment count is bounded at
2^32, the NIST SP 800-38D per-key invocation limit; a decoder must reject a
larger count before processing any payload.

Integrity is not provenance. The format is symmetric: anyone who holds the
generated secret can create a file that verifies identically, so a valid file
proves what its contents are, not who produced it. The format also carries no
freshness information, so an older valid file decrypts normally (no rollback
protection).

## Conformance

| Component | Specification |
|---|---|
| AES-256-GCM | NIST SP 800-38D; ISO/IEC 19772:2020 |
| AEAD interface | RFC 5116 |
| HKDF-SHA256 | RFC 5869 |
| HMAC-SHA256 | RFC 2104; FIPS 198-1 |
| 96-bit nonce construction | NIST SP 800-38D §8.2.1.2 |
| Base32 secret display | RFC 4648 |
| ASCII armor checksum | CRC-24 from RFC 4880 §6.1 |

The armor is a transport wrapper: its CRC detects accidental corruption only
and is not a security control.

## Compatibility

v9 files are not readable by v8 or earlier releases, and v9 releases do not read
earlier files. There is no dual-format path: the version is checked before any
key derivation. No compatibility mode exists for earlier formats.
