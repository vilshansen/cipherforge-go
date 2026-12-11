# Cipherforge

Cipherforge is a command-line tool for encrypting and decrypting files. It uses
modern, well-audited cryptographic standards throughout and is built with
long-term archival in mind — meaning an archive encrypted today should still be
decryptable decades from now, even if the original binary is gone.

It handles files of any size through 1 MiB streaming segments, so memory usage
stays constant regardless of whether you're encrypting a 10 KB text file or a
100 GB disk image. Every encrypted file is authenticated: tampering with the
header, payload, or trailer is detected. For CLI file decryption, plaintext is
staged and is not published to the destination until the complete file has
successfully decrypted.

By default, a secret is generated automatically from a cryptographically
secure random source. Cipherforge prints the secret once — store it somewhere
safe; it cannot be recovered.

> **Format v8 — clean break.** This release writes and reads v8 files only. v7
> files are rejected with exit code 3, and v8 files are not readable by v7
> binaries. Keep a v7.2.3 binary (or migrate your archives) if you still need to
> open data written by an earlier release.

---

## Documentation

Cipherforge ships with five documents, each written for a different audience:

| Document | Audience | Purpose |
|---|---|---|
| **[README.MD](README.MD)** (this file) | All users | Installation, quick start, usage, and a high-level "How It Works" overview |
| **[CRYPTODESIGN.MD](CRYPTODESIGN.MD)** | Developers, security reviewers | Rationale behind AES-256-GCM, HKDF-SHA256 key derivation, nonce management, authentication, and post-quantum considerations |
| **[FILEFORMAT.MD](FILEFORMAT.MD)** | Developers implementing a decoder, maintainers | Authoritative `.cfo` binary format specification. Byte-level layout, field-by-field security analysis, pseudocode for the decryption algorithm, and what each field protects against |
| **[ARCHITECTURE.MD](ARCHITECTURE.MD)** | Contributors, new developers | Codebase structure, layered architecture, data flow diagrams, TUI design, build system, and rationale for Go as the implementation language |
| **[RELEASE.MD](RELEASE.MD)** | Maintainers, release managers | Step-by-step runbook for bumping the version, building all platforms, and publishing a tagged release to GitHub |

### Suggested Reading Order

1. **Start here** (README.MD) — install the tool, encrypt a test file, get
   comfortable with the CLI and TUI. The "How It Works" section gives a
   high-level tour of the cryptography without diving into specifics.

2. **CRYPTODESIGN.MD** — once you want to understand *why* each algorithm was
   chosen. This is the document to read before relying on Cipherforge for
   sensitive data. It assumes you have some cryptography background.

3. **FILEFORMAT.MD** — if you need to write a compatible decoder in another
   language, audit the format for security, or understand what happens at the
   byte level. This is the specification; everything else is commentary.

4. **ARCHITECTURE.MD** — if you plan to contribute to the codebase or want to
   understand how the Go packages are organized before reading the source.

5. **RELEASE.MD** — if you are releasing a new version: the exact steps to
   bump the version, run the build, and publish the GitHub release.

---

## Table of Contents

- [Documentation](#documentation)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
  - [Examples](#examples)
  - [Writing to stdout](#writing-to-stdout)
  - [Correcting a mistyped secret](#correcting-a-mistyped-secret)
  - [Notes on output filenames](#notes-on-output-filenames)
  - [TUI Keyboard Reference](#tui-keyboard-reference)
- [How It Works](#how-it-works)
  - [Secret Generation](#secret-generation)
  - [Key Derivation](#key-derivation)
  - [Key Separation](#key-separation)
  - [Encryption](#encryption)
  - [Nonce Management](#nonce-management)
  - [Authentication and Integrity](#authentication-and-integrity)
  - [Memory Safety](#memory-safety)
  - [Post-Quantum Security](#post-quantum-security)
- [File Format](#file-format)
- [Long-Term Archival](#long-term-archival)
- [Security Considerations](#security-considerations)
- [Building from Source](#building-from-source)


## Installation

Pre-built binaries for Linux, Windows, macOS, and FreeBSD are available on the
[Releases](../../releases) page. Download the binary for your platform, make it
executable, and place it somewhere on your `PATH`.

```bash
# Linux / macOS
chmod +x cfo
sudo mv cfo /usr/local/bin/
```

On Windows, rename `cfo.exe` and add its location to your `PATH` via System
Properties → Environment Variables.

## Quick Start

**Launch the terminal UI (no flags):**
```
cfo
```
Cipherforge opens a full-screen terminal interface with a main menu:

1. Encrypt file
2. Decrypt file
3. Encrypt text
4. Decrypt text
5. Quit

Navigate with arrow keys or press 1–5 for shortcuts. The TUI guides you
through the file picker, progress display, and results — all with
keyboard-driven navigation.

**Encrypt text for copy/paste:**
Select "Encrypt text" from the menu, type or paste any text, and get
base64-encoded output you can copy directly to your clipboard with `Shift+C`.
The generated secret is shown on the results screen.

**Encrypt a file:**
```
cfo -e document.pdf
```
Cipherforge prints a generated secret and writes `document.pdf.cfo` alongside
the original. The original file is not modified or removed.

```
cfo: Save this generated secret — it cannot be recovered.
7QK2-9XZ4-RT6H-N3VW-8BDF-5GJ2-MNPQ-RSTU-VWXY-Z345-678M-NPQR-STUV
```

**Decrypt a file:**
```
cfo -d document.pdf.cfo
```
You will be prompted for the generated secret. Output is written to `document.pdf`.
If that file still exists — which it will, because encrypting never removes the
plaintext — Cipherforge refuses to replace it unless you pass `-f`:

```
cfo -d document.pdf.cfo -f
```

Or delete/move the original first. This is the same overwrite rule the TUI
enforces with a confirmation screen.

That's all there is to it.

## Usage

```
cfo [options]

Options:
  -e <path>    Encrypt a file or glob pattern
  -d <path>    Decrypt a .cfo file or glob pattern
  -o <file>    Output filename (requires a single input file)
  -s, --secret-file <file>
               Decrypt: read the secret from a file instead of the terminal
  -b, --base64      Wrap encrypted output in base64 armor (BEGIN/END markers,
                    68-char lines) for easy copy/paste (encrypt only)
  -i, --interactive Launch the full-screen terminal UI
  -q, --quiet       Suppress all non-error output (including a correction notice)
  -f, --force       Overwrite output file if it already exists
  -h, --help        Show help text
  -v, --version     Show version information
```

Only one of `-e` or `-d` may be used at a time.

### Exit Codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 1 | Usage error or I/O failure |
| 2 | The secret did not authenticate the file |
| 3 | Not a valid `.cfo` file, unsupported version, or corrupt/tampered data |

Scripts can distinguish a wrong secret (2) from a damaged archive (3) without
parsing stderr.

### Examples

Encrypt a single file:
```bash
cfo -e report.pdf
```

Encrypt all `.txt` files in a directory (quote the pattern to prevent shell
expansion):
```bash
cfo -e "documents/*.txt"
```

Encrypt multiple explicit files:
```bash
cfo -e notes.txt passwords.kdbx secrets.tar
```

Decrypt a single file:
```bash
cfo -d report.pdf.cfo
```

Decrypt all `.cfo` files in a directory:
```bash
cfo -d "archives/*.cfo"
```

Decrypt non-interactively (piping the generated secret from a file or secret
manager):
```bash
echo "$SECRET" | cfo -d archive.cfo
```
When stdin is not a terminal, Cipherforge reads the secret from stdin instead
of prompting. This is useful for scripted or automated workflows.

Encrypt to armored base64 output (easy copy/paste, GPG-style):
```bash
cfo -e secret.txt --base64
cfo -d secret.txt.cfo --base64 -o -
```
Decrypting with `--base64` requires GPG-style armored input (bare base64 is
not accepted).

### Writing to stdout

When the ciphertext is written to stdout, the generated secret is written to
**stderr** instead. The two must never share a stream — otherwise the secret
would sit alongside the ciphertext it protects:

```bash
cfo -e document.pdf -o - > document.pdf.cfo 2> document.pdf.secret
```

In this mode stderr carries exactly one line, the secret, so the captured file
can be handed straight back to `-s`:

```bash
cfo -d document.pdf.cfo -s document.pdf.secret -o document.pdf
```

(The `Save this generated secret` reminder is suppressed here, and under `-q`,
so it cannot contaminate a machine-readable secret file.)

Decryption to stdout is staged: plaintext is released only once the entire
payload has authenticated. A ciphertext whose later segment was modified
produces no output at all, instead of the valid plaintext that preceded the
damaged segment. The trade-off is that the plaintext is written once to a
temporary file before it is streamed out.

```bash
echo "$SECRET" | cfo -d document.pdf.cfo -o -
```

### Correcting a mistyped secret

If a decryption fails because the supplied secret contains a single transcription
error, Cipherforge can search for a nearby secret that matches the file's
256-bit key-commitment tag. The search covers:

- one character substituted for another
- two adjacent characters transposed
- one character deleted
- one character inserted

The trailer contains a **public** 32-byte key-commitment tag. It lets Cipherforge
test whether a nearby candidate derives the same encryption key for this file,
without decrypting the payload — no plaintext is produced during the search. The
commitment does not reveal the generated secret.

When a candidate matches, decryption continues with it:

```
cfo: warning: The supplied secret did not authenticate archive.cfo, but a single-edit correction does. Update your stored copy.
cfo: corrected secret: 7QK2-9XZ4-RT6H-N3VW-8BDF-5GJ2-MNPQ-RSTU-VWXY-Z345-678M-NPQR-STUV
```

A candidate is accepted only when it reproduces the file's 256-bit key-commitment
tag, so the result is cryptographically authenticated for that file rather than a
heuristic guess. The search is bounded to a single edit: it cannot recover an
arbitrary lost secret, and it does not correct errors outside the four cases
above.

In the CLI the corrected secret is written to **stderr**, keeping it out of the
data stream; treat that output as sensitive secret material and store the
corrected secret securely. The terminal UI applies the same correction and shows
the corrected secret on the results screen instead, where `c` copies it to the
clipboard.

### Notes on output filenames

Encryption appends `.cfo` to the input filename: `photo.jpg` becomes
`photo.jpg.cfo`. Decryption strips the `.cfo` suffix to recover the original
name. If the input does not end with `.cfo`, `.dec` is appended instead.
By default, Cipherforge will not overwrite an existing output file — use
`-f` / `--force` to override this safety check. The terminal UI has no `-f`
equivalent: it asks for confirmation instead, and defaults to Cancel, so a
stray keypress cannot replace a file. This matters most when decrypting
`archive.txt.cfo` while `archive.txt` still exists.

### TUI Keyboard Reference

| Key | Context | Action |
|---|---|---|
| `↑` `↓` / `j` `k` | Menus, lists | Navigate |
| `1`–`5` | Main menu | Jump to option |
| `Enter` | Menus, checkboxes | Select / toggle |
| `Space` | Checkboxes | Toggle |
| `Tab` / `Shift+Tab` | Secret screen | Cycle fields |
| `←` `→` / `Tab` | Overwrite prompt | Choose Cancel or Overwrite |
| `Enter` | Overwrite prompt | Confirm the selected choice (defaults to Cancel) |
| `y` | Overwrite prompt | Overwrite the existing file |
| `n` / `Esc` | Overwrite prompt | Cancel and return to the secret screen |
| `Esc` | Sub-screens | Go back |
| `q` | Main menu | Quit |
| `c` | Results screen | Copy the generated or corrected secret to clipboard |
| `Shift+C` | Results screen | Copy encrypted/decrypted text |
| `↑` `↓` `Enter` / `j` `k` / `PgUp` `PgDn` / `Home` `End` | Results screen | Scroll long text |
| `Ctrl+S` | Text input | Confirm and proceed |
| Type characters | File picker | Type-ahead search |
| `Backspace` | File picker | Go up one directory |

To control the output filename directly, use the `-o` flag (single file only):
```bash
cfo -e backup.tar -o archive.cfo
cfo -d archive.cfo -o restored.tar
```

The original filename and extension remain visible in the `.cfo` filename.
If that is a concern (e.g. storing archives in a shared or cloud location),
rename the file before encrypting:

```bash
mv sensitive-contracts.pdf archive.pdf
cfo -e archive.pdf
```

The same goes for compression which must be done prior to encryption with 
Cipherforge:

```bash
tar czf sensitive-data.tar.gz data.pdf
cfo -e sensitive-data.tar.gz
```

## How It Works

### Secret Generation

Cipherforge generates the encryption secret automatically — human-chosen
passwords are the leading cause of cryptographic failure in practice, so there
is no option to supply one.

The generated secret is 52 characters drawn from a 31-character clean pool
(`2–9` and `A–Z` excluding `I`, `L`, and `O`) using `crypto/rand`, Go's interface
to the operating system's cryptographically secure random number generator. Only
uppercase letters and digits are used, and the pool excludes both members of
every confusable pair (`0`/`O`, `1`/`I`/`L`), so a secret can be read aloud or
transcribed from paper without ambiguity.

For readability the characters are printed in dash-separated groups of four. The
dashes are cosmetic on input: a secret shaped like a generated one is uppercased
and regrouped, so `7QK2-9XZ4-…`, `7QK29XZ4…` and their lowercase forms all work.
Secret files are treated the same way; anything that is not shaped like a
generated secret (a passphrase) is used exactly as stored.

**Why 52 characters?** Each character carries about 4.95 bits of entropy
(log₂ 31 ≈ 4.95), so 52 characters give ~257.6 bits — above the 256-bit strength
of the encryption key, while 51 characters would be only ~252.7 bits. 52 also
divides evenly by the group size, so the displayed secret has no ragged tail.
Only the characters contribute entropy; the separators do not.

**Rejection sampling** is used during generation to eliminate modulo bias.
`crypto/rand.Int` draws an unbiased random integer in [0, poolSize), avoiding
the favouritism toward early pool characters that a naive `byte % 31` would
introduce. The result is a perfectly uniform distribution across all 31
characters.

```
7QK2-9XZ4-RT6H-N3VW-8BDF-5GJ2-MNPQ-RSTU-VWXY-Z345-678M-NPQR-STUV
```

The generated secret is emitted once, at the time of encryption, and is the
credential from which the file keys are derived. When ciphertext is written to
stdout (`-o -`), the secret is written to stderr so it cannot be mixed into the
ciphertext stream.

A completely lost secret cannot be recovered — Cipherforge does not store it and
there is no backdoor or key escrow. If the secret is available but contains one
supported transcription error, Cipherforge can attempt to correct it using the
file's key commitment; see
[Correcting a mistyped secret](#correcting-a-mistyped-secret). Store the original
secret in a password manager or print it and keep it physically secure alongside
the archive.

---

### Key Derivation

The generated secret is high-entropy random material and is used as HKDF input
keying material. A random 16-byte **salt** is generated for each file and
stored in the header. HKDF-SHA256 derives 96 bytes per file, so the salt makes
keys independent across files while retaining deterministic decryption.

There is no password-based KDF because Cipherforge does not accept
human-chosen encryption passwords. The secret is generated by the OS CSPRNG
and shown exactly once.

### Key Separation

The HKDF-SHA256 expansion produces 96 bytes of key material per file, which is
split into three non-overlapping keys:

- **Bytes 0–31** → `encKey`: the AES-256-GCM encryption key
- **Bytes 32–63** → `macKey`: the HMAC-SHA256 key used to authenticate the
  file trailer
- **Bytes 64–95** → `commitKey`: the HMAC-SHA256 key used for the
  key-commitment tag

Each key serves exactly one cryptographic role. v8 added `commitKey`; in v7 the
commitment reused `encKey`, which was the one place the design did not separate
keys.

### Encryption

Files are split into segments of up to **1 MiB (1,048,576 bytes)**. Each
segment is individually encrypted with AES-256-GCM.

**AES-256-GCM** is an Authenticated Encryption with Associated Data
(AEAD) construction. It provides both:

- **Confidentiality** — via AES-256 in Galois/Counter Mode
- **Integrity** — via a 16-byte GCM authentication tag appended to each segment

Each segment uses a 12-byte nonce formed from a random 4-byte per-file prefix
and an 8-byte big-endian segment counter. This guarantees uniqueness within
the file key without relying on random 96-bit nonce collision resistance.

The write structure for each segment is:

```
[Segment Length: 8 bytes] [Ciphertext + GCM Tag]
```

The 8-byte length prefix allows the decoder to read exactly the right number of
bytes per segment without scanning for delimiters or knowing the total file size
in advance.

### Nonce Management

A 4-byte **Nonce Prefix** is generated randomly and stored once in the file
header. Individual per-segment nonces are constructed from it and the segment
counter:

```
segment_nonce[i] = noncePrefix || uint64_big_endian(i)
```

Where `i` is the 64-bit segment counter encoded as an 8-byte big-endian value.
Nonce reuse under AES-GCM is catastrophic, so the counter must never reset for
a given file key.

This is preferable to simpler approaches for two reasons:

The prefix/counter construction stores only four random bytes once in the
header and makes nonce uniqueness mechanically auditable.

The counter is encoded in a fixed-width big-endian field, so each segment has a
distinct nonce for the file's encryption key. The random prefix prevents nonce
reuse across independently keyed files in normal operation.

### Authentication and Integrity

Cipherforge provides authentication at two levels.

**Per-segment authentication** via GCM tags. Each segment includes a
16-byte tag that authenticates the ciphertext. Decryption of any segment
fails immediately if the ciphertext has been modified. The
**Additional Authenticated Data (AAD)** passed to the AEAD on each segment
includes the segment counter, the plaintext length, and the file salt:

```
AAD = uint64_big_endian(segment_index) || uint64_big_endian(plaintext_length) || file_salt
```

Binding the segment index to the AAD means an attacker cannot reorder segments
— segment 3's tag will not validate if it is presented as segment 7. Binding
the salt ties each segment to its file, so a segment cannot be transplanted into
another file even if that file somehow shared a key.
the plaintext length makes the AAD self-contained and robust to any future
changes in how overhead is calculated.

Per-segment AEAD alone has a gap: it cannot detect attacks on the file as a
whole, such as swapping the header from one ciphertext to another, truncating
the file at a segment boundary, or appending extra segments.

**File-level authentication** via HMAC-SHA256 trailer. After all segments are
written, a 72-byte trailer is appended:

```
[Segment Count: 8 bytes] [HMAC-SHA256(macKey, "cipherforge-trailer-hmac-v8-aes256-gcm"
|| suite || flags || salt || noncePrefix || segmentCount): 32 bytes]
[Key-Commitment Tag: 32 bytes] HMAC-SHA256(commitKey, "cipherforge-commitment-v3" || fileSalt)
```

The HMAC commits to the suite, flags, salt, nonce prefix, and
the total segment count
in a single tag. This closes the gap left by per-segment AEAD:

- **Header substitution** — swapping the salt or nonce prefix from another
  file (even one encrypted with the same secret) invalidates the HMAC
- **File truncation** — removing segments changes the segment count, invalidating
  the HMAC
- **Segment appending** — adding segments also changes the count

Critically, the trailer is **verified before any plaintext is written to disk**.
This means a wrong secret, a corrupted file, or a tampered header is detected
upfront, without streaming the entire ciphertext. The decoder reads the trailer
from the end of the file, verifies the HMAC, and only then proceeds with
sequential decryption.

Note that the trailer covers file metadata, while each segment carries its own
AES-GCM tag. A segment modified in the middle of the payload is therefore
detected only when that segment is reached, which can be after earlier plaintext
has been produced. Callers that stream to a live consumer should rely on the
staged output behaviour described in [Writing to stdout](#writing-to-stdout).

If encryption or decryption fails at any point, the incomplete output file is
automatically deleted. A failed decryption will never leave partial plaintext
on disk.

---

### Memory Safety

Sensitive material — the derived keys and the generated secret — is stored in
byte slices (`[]byte`) rather than Go strings. Go strings are immutable and
interned; once allocated, the runtime may hold copies in memory indefinitely and
there is no way to force them to be zeroed. Byte slices give direct control over
the underlying memory.

All sensitive byte slices are explicitly zeroed immediately after use:
```go
for i := range b {
    b[i] = 0
}
runtime.KeepAlive(b)
```

The `runtime.KeepAlive` call is essential. Without it, the Go compiler can
legally eliminate the zeroing loop as a "dead store" — a write to memory that
is never subsequently read. `KeepAlive` proves to the compiler that the slice
is still live after the loop, preventing this optimisation.

Both derived keys (`encKey` and `macKey`) are additionally locked into physical
RAM using `mlock(2)` on Unix/Linux/macOS and `VirtualLock` on Windows. This
prevents the operating system from swapping the key material to the pagefile or
swap partition, where it could potentially be recovered by an attacker with disk
access. The lock is best-effort: it is silently ignored in sandboxed
environments or containers where the process lacks sufficient `RLIMIT_MEMLOCK`.
Zeroing is always performed regardless of whether locking succeeded.

---

### Post-Quantum Security

All cryptographic primitives used by Cipherforge are symmetric. This is
significant because the threat posed by quantum computers differs sharply
between symmetric and asymmetric cryptography.

Shor's algorithm can break RSA and elliptic-curve cryptography in polynomial
time on a sufficiently powerful quantum computer. Cipherforge uses neither.

Grover's algorithm can search an unstructured keyspace in O(√N) time rather
than O(N), effectively halving the security level of symmetric primitives. A
256-bit key provides approximately **128 bits of post-quantum security** under
Grover — which NIST SP 800-57 considers sufficient for the foreseeable future
(NIST's "Category 1" post-quantum security target is 128 bits).

AES-256-GCM, HMAC-SHA256, and HKDF-SHA256 are all unaffected
by Shor's algorithm. The symmetric design of Cipherforge makes it
post-quantum-ready without any special configuration.

---

## File Format

All multi-byte integer values are stored in **big-endian** byte order.

```
+------------------------------------------------------------------------+
|                           FILE HEADER (ONCE)                           |
+-------------------+---------------------+-----------+------------------+
| Field Name        | Data Type           | Length    | Value            |
+-------------------+---------------------+-----------+------------------+
| Magic             | byte array          | 9 bytes   | 0xC1PHRF0RGE     |
| Version           | uint32 (big-endian) | 4 bytes   | 0x00000008       |
| Suite             | uint8               | 1 byte    | AES-256-GCM      |
| Flags             | uint8               | 1 byte    | 0x00             |
| Salt              | byte array          | 16 bytes  | HKDF salt        |
| Nonce Prefix      | byte array          | 4 bytes   | GCM nonce prefix |
+-------------------+---------------------+-----------+------------------+
|              ENCRYPTED PAYLOAD (REPEAT UNTIL TRAILER)                  |
+-------------------+---------------------+-----------+------------------+
| Field Name        | Data Type           | Length    | Value/Purpose    |
+-------------------+---------------------+-----------+------------------+
| Segment Length    | uint64              | 8 bytes   | Ciphertext+Tag   |
| Ciphertext        | byte array          | <= 1 MiB  | Encrypted data   |
| GCM Tag           | byte array          | 16 bytes  | Auth tag         |
+-------------------+---------------------+-----------+------------------+
|                          FILE TRAILER (ONCE)                           |
+-------------------+---------------------+-----------+------------------+
| Field Name        | Data Type           | Length    | Value/Purpose    |
+-------------------+---------------------+-----------+------------------+
| Segment Count     | uint64              | 8 bytes   | Total segments   |
| Trailer HMAC      | byte array          | 32 bytes  | HMAC-SHA256      |
+-------------------+---------------------+-----------+------------------+
```

**Header** (35 bytes fixed):
- `Magic` (8 bytes): `0xC1 0x50 0x48 0x52 0x46 0x30 0x52 0x47` — allows fast
  rejection of non-`.cfo` files before any key derivation is attempted
- `Version` (4 bytes): format version, currently `0x00000008`
- `Suite` (1 byte): `0x01` for AES-256-GCM
- `Flags` (1 byte): reserved and must be zero
- `Salt` (16 bytes): random HKDF salt, unique per file
- `Nonce Prefix` (4 bytes): random prefix for the 12-byte GCM nonce

**Payload** (repeating):
Each segment is prefixed with an 8-byte big-endian length, followed by the
ciphertext and its 16-byte GCM tag. The length field records the combined
size of ciphertext and tag, not the plaintext size. Maximum segment ciphertext
size is 1,048,576 + 16 bytes (plaintext + AEAD overhead).

**Trailer** (72 bytes fixed):
- `Segment Count` (8 bytes): total number of segments written
- `Trailer HMAC` (32 bytes): `HMAC-SHA256(macKey, "cipherforge-trailer-hmac-v8-aes256-gcm" || suite || flags || salt || noncePrefix || segmentCount)`
- `Key-Commitment Tag` (32 bytes): `HMAC-SHA256(commitKey, "cipherforge-commitment-v3" || fileSalt)`

The trailer is always at `EOF - 72`. The decoder seeks to this offset first,
verifies the HMAC and key-commitment tag, then performs a single sequential
read of the payload.

**Header size**: 9 + 4 + 1 + 1 + 16 + 4 = **35 bytes** (v8)
**Minimum valid file size**: 35 (header) + 72 (trailer) = **107 bytes**
**Overhead per segment**: 8 (length) + 16 (tag) = **24 bytes**  
**File overhead**: 137 bytes + 24 bytes per segment

---

## Long-Term Archival

Cipherforge is designed so that an archive created today can be decrypted years
or decades from now, even in the absence of the original binary.

**Keep the matching binary for old archives.** Format versions do not
interoperate. v8 rejects v7 files, so an archive written by an older release
needs that release (or a re-encryption under v8) to be read. Archival guidance
should record which format version produced each archive.

**Binary portability.** Go compiles to self-contained static binaries with no
runtime dependencies. A binary built for `linux/amd64` today will run on a
future Linux system without installing a runtime, interpreter, or dependency
manager. Go's backwards-compatibility guarantee also means the source code can
be recompiled against any future Go toolchain without modification.

**Standardised primitives.** Every cryptographic primitive is a published
standard:

| Primitive | Standard |
|-----------|----------|
| AES-256-GCM | NIST SP 800-38D |
| HMAC-SHA256 | RFC 2104, FIPS 198-1 |
| HKDF-SHA256 | RFC 5869, NIST SP 800-56C |

If the compiled binary is unavailable on a future platform, the file format
above is a complete specification. Any developer with access to a
standards-conformant cryptographic library can write a compatible decoder from
scratch.

**Practical recommendation for long-term archives:**

1. Store the generated secret in at least two physically separate locations (e.g. a
   printed copy in a fireproof safe and a trusted password manager)
2. Keep a copy of the source code and/or compiled binary alongside the archive
3. Record the platform the binary was built for
4. Test decryption periodically — do not wait until you need the file to
   discover the secret is missing

The most common failure mode for encrypted long-term archives is not
cryptographic weakness — it is secret loss.

---

## Security Considerations

**The generated secret is shown once.** The generated secret is the credential
from which the file keys are derived. Cipherforge does not store or recover the
secret, so a completely lost secret means the data is unrecoverable — there is no
backdoor and no key escrow. It can, however, identify the secret when the value
you supply differs from it by a single supported edit; see
[Correcting a mistyped secret](#correcting-a-mistyped-secret).

**Clipboard copies are cleared on a timer, but still leave the process.** When
the terminal UI copies a secret to the clipboard it schedules a clear 30 seconds
later, and only performs it if the clipboard still holds that exact secret — an
unrelated entry you copied in the meantime is left alone. Until that timer fires
the secret remains readable by other applications and may be synchronized to
other devices by clipboard-history or cloud-clipboard features. The CLI's
corrected-secret notice is suppressed by `-q`. Prefer a password manager or an
encrypted file over the clipboard.

**The filename is not encrypted.** The `.cfo` extension is appended to the
original filename. `payroll-2026.xlsx` becomes `payroll-2026.xlsx.cfo`. The
contents are protected; the name is not. Rename before encrypting if the
filename itself is sensitive.

**Cipherforge does not encrypt in place.** The original file is never modified.
After encrypting, you are responsible for securely deleting the plaintext
original if required. On most filesystems, `rm` does not overwrite file data;
use a tool like `shred` (Linux) or `Secure Empty Trash` (macOS) if this matters.

**Side-channel attacks on the decrypting machine.** Cipherforge mitigates
in-process memory exposure via zeroing and `mlock`, but it cannot protect
against a compromised operating system, a hardware keylogger, or an attacker
with live access to the machine's RAM. The threat model assumes a trustworthy
execution environment.

**Integrity is not provenance.** Cipherforge is symmetric: anyone who holds the
generated secret can produce a `.cfo` file that verifies exactly as well as one
you made yourself. A valid file proves that its contents have not been altered,
not who created it.

**There is no rollback protection.** An older valid `.cfo` encrypted under the
same secret decrypts normally, so an attacker with write access to your storage
can present a previous version of a document. If version ordering matters,
record it outside Cipherforge.

**The plaintext size is exact, not approximate.** The payload layout fixes the
plaintext length precisely (the file size minus the fixed per-segment and file
overhead), so anyone holding a `.cfo` knows the exact size of the original.

**Authenticated encryption is not compression or steganography.** A `.cfo`
file is identifiable as a Cipherforge archive by its magic bytes. Anyone who
can see the file knows it exists and that it was encrypted with Cipherforge,
even if they cannot read the contents.

---

## Building from Source

Requires Go 1.25 or later.

**Static, reproducible binaries.** Binaries are built with `CGO_ENABLED=0`,
`-trimpath`, and `-buildvcs=false`, producing fully static executables with no
libc/CGo runtime dependency. `git` is never required to compile.

### The build entry point

One Go program, [`tools/build`](tools/build/main.go), does everything: unit
tests, the integration suite, cross-compilation, checksums and the source
archive. There are no shell or PowerShell build scripts to drift out of sync —
run it from the repository root.

```bash
go run ./tools/build                            # all targets, tests, packaging
go run ./tools/build -platforms linux/amd64     # one target
go run ./tools/build -skip-integration          # unit tests only
go run ./tools/build -no-compress               # skip UPX
go run ./tools/build -help                      # every flag
```

It needs nothing but the Go toolchain — hashing, archives and the integration
suite are standard library. (The previous `build-all.sh` / `build-all.ps1` pair
were two independent implementations that had drifted apart: the shell version
produced checksums, a source archive and compressed binaries, the PowerShell
version produced none of those.)

The tool runs the unit tests **and** the integration suite before compiling, and
aborts on any failure. The integration suite runs the freshly built binary
through a real encrypt/decrypt workflow (round-trips, multi-file, stdin/stdout,
tampering, truncation, wrong secret, atomic publication, quiet mode, secret
files, and a killed-mid-encryption fault test) and checks exit codes 2/3.

Unit tests are ordinary `go test` results, so Go reuses cached results between
runs — the first run after a code change compiles and takes longer, later runs
are nearly instant. Results stream as each package finishes; pass `-verbose` to
see individual tests.

**Where the version comes from.** The version is read from `cmd/cfo/main.go`
(`var Version = "..."`), so there is exactly one place to bump it. `-version` or
a `VERSION` environment variable overrides it for a one-off build.

Output layout:

```
dist/
├── originals/<os>/<arch>/cfo[.exe]   # static binaries to ship
├── compressed/<os>/<arch>/cfo[.exe]  # UPX copies, when UPX is installed
├── checksums.txt                     # sha256 of every original
└── cipherforge_source.tar.gz         # source archive of this commit
```

`dist/originals/` is the future-proof artifact; `dist/compressed/` is a
convenience copy. UPX is used only if it is on `PATH` and is skipped for macOS
(Mach-O code signatures); `-no-compress` disables it entirely.

### Offline builds with vendored dependencies

The `vendor/` directory is not committed (it is git-ignored). Snapshot the
dependencies once while online, then build with no network:

```bash
go run ./tools/build -vendor   # once: go mod vendor, then build offline
go run ./tools/build           # later: detects vendor/ and stays offline
```

With `vendor/` present the tool sets `GOFLAGS=-mod=vendor` and `GOPROXY=off`, and
exports `GOTOOLCHAIN=local` either way so a missing module can never trigger a
toolchain download.

### Manual builds for specific platforms

To build a single binary yourself without the build tool, set `GOOS` and
`GOARCH`, keep `CGO_ENABLED=0` for a fully static binary, and run `go build`:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o cfo-linux-amd64 ./cmd/cfo/
```

Supported platforms:

| OS      | Architectures      | Output name |
|---------|--------------------|-------------|
| Linux   | amd64, arm64, 386  | `cfo`       |
| Windows | amd64, 386         | `cfo.exe`   |
| macOS   | amd64, arm64       | `cfo`       |
| FreeBSD | amd64              | `cfo`       |

Recommended flags for a reproducible, static release build:

```bash
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build \
  -trimpath -buildvcs=false \
  -ldflags "-s -w -X main.Version=8.0.0 -X main.GitCommit=$(git rev-parse --short HEAD 2>/dev/null || echo none)" \
  -o cfo-darwin-arm64 ./cmd/cfo/
```

Notes:

- `GOOS`/`GOARCH` follow Go's naming: `darwin/arm64` (Apple Silicon),
  `windows/amd64`, `freebsd/amd64`, `linux/386`, and so on.
- On Windows the output is `cfo.exe`; on all other platforms it is `cfo`.
- `CGO_ENABLED=0` produces a fully static binary (no libc), so it runs on any
  matching OS/arch without shared libraries.
- `-mod=vendor` builds against the local `vendor/` tree (create it first with
  `go mod vendor`); omit it to use normal module resolution instead.
- `-X main.Version` / `-X main.GitCommit` stamp the version and commit into the
  binary (defaults: `8.0.0` and `none`).
- A C toolchain (`build-essential` on Debian/Ubuntu) is only needed for the
  optional `--race` unit-test run. Everything else, including all
  cross-compilation, is pure Go.

To run the tests manually (against the vendored tree — create it first with
`go mod vendor`):
```bash
go test -mod=vendor -cover ./...
```

---

## License

Copyright (c) 2026 Peter Vils Hansen. See [LICENSE](LICENSE) for details.
