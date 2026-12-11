# Cipherforge File Format

This is the authoritative specification for the current `.cfo` binary format,
version 8. The current release uses AES-256-GCM only.

v8 is a clean break. A v8 decoder accepts v8 files only: a v7 file is rejected
with an "unsupported file version" error rather than guessed at. v8 differs from
v7 in three ways, all of them deliberate:

1. key derivation produces a third key (`commitKey`), so the key-commitment tag
   no longer reuses the AES-GCM key;
2. the per-segment AAD also binds the file salt, so a segment is tied to its file
   and not merely to its position;
3. the derivation and HMAC context strings carry v8/v3 identifiers so the two
   formats can never be confused.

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
| 9 | 4 | Version: uint32, value `8` |
| 13 | 1 | Suite: value `1` = AES-256-GCM |
| 14 | 1 | Flags: must be zero |
| 15 | 16 | File salt, random |
| 31 | 4 | Nonce prefix, random |

The salt and nonce prefix are public but authenticated by the trailer HMAC.

## Key Derivation

```
raw       = HKDF-SHA256(secret, fileSalt,
                        "cipherforge-file-key-v3", 96)
encKey    = raw[0:32]
macKey    = raw[32:64]
commitKey = raw[64:96]
```

`encKey` is used by AES-256-GCM, `macKey` only for the trailer HMAC, and
`commitKey` only for the key-commitment tag. The three are independent 32-byte
outputs of the same HKDF expansion.

HKDF does not stretch low-entropy input: `secret` must be generated random
material (the CLI generates 52 characters, about 258 bits), never a passphrase.

## Payload

Each plaintext segment contains at most 1 MiB and is encoded as:

```
uint64_be(ciphertextLength) || ciphertext || 16-byte GCM tag
```

The length includes the tag. Valid lengths are at least 16 and at most
1,048,592 bytes. Segment `i` uses:

```
nonce_i = noncePrefix || uint64_be(i)
AAD_i   = uint64_be(i) || uint64_be(plaintextLength) || fileSalt
```

The counter construction guarantees unique nonces within the file. A decoder
must never substitute random nonces or reset the counter. The 32-byte AAD binds
the tag to the segment's position, its plaintext length, and the file it belongs
to.

## Trailer

The final 72 bytes are:

| Offset from EOF | Length | Field |
|---:|---:|---|
| -72 | 8 | Segment count |
| -64 | 32 | Trailer HMAC-SHA256 |
| -32 | 32 | Key-commitment HMAC-SHA256 |

The trailer HMAC is:

```
HMAC-SHA256(macKey,
  "cipherforge-trailer-hmac-v8-aes256-gcm" ||
  uint8(1) || uint8(0) || fileSalt || noncePrefix ||
  uint64_be(segmentCount))
```

The key commitment is:

```
HMAC-SHA256(commitKey, "cipherforge-commitment-v3" || fileSalt)
```

The trailer is verified before payload processing. The payload reader is
limited to the bytes between the 35-byte header and the 72-byte trailer, so
extra bytes and inconsistent segment counts are rejected.

## Decryption Algorithm

1. Read and validate the magic and version (must be 8).
2. Validate suite `1` and zero flags.
3. Read salt and nonce prefix.
4. Derive `encKey`, `macKey`, and `commitKey` from the secret and salt.
5. Read and verify the fixed trailer with constant-time comparisons.
6. Seek to byte 35 and read exactly the payload region.
7. For each segment index, validate the length, derive its prefix/counter
   nonce, reconstruct AAD, and call AES-GCM `Open`.
8. Reject any unread payload bytes after the declared segment count.

## Security Notes

The format authenticates metadata, segment ordering, segment lengths, payload,
file truncation, and segment appending. It does not conceal file existence,
output names, or the plaintext size — and that size is **exact**, not
approximate: each segment contributes a fixed 8-byte length prefix plus a 16-byte
tag, so `plaintextLength = fileSize - 35 - 72 - 24 × segmentCount`. Nonce
uniqueness is mandatory for AES-GCM; the specified prefix/counter construction
provides it within each file key.

The segment count is bounded at 2^32 (the NIST SP 800-38D per-key invocation
limit); a decoder must reject a larger count before processing any payload.

Integrity is not provenance. The format is symmetric: anyone who holds the
generated secret can create a file that verifies identically, so a valid file
proves what its contents are, not who produced it. The format also carries no
freshness information, so an older valid file decrypts normally (no rollback
protection).

## Compatibility

v8 files are not readable by v7 releases, and v8 releases do not read v7 files.
There is no dual-format path: the version byte is checked before any key
derivation. Archives that must remain readable need the v7.2.3 binary.
