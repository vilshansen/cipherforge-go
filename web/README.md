# Multi-Format Encryptor (browser edition)

`cipherforge_web.html` is a single-file, offline browser tool for three formats:

- **Cipherforge v9** (binary v11) `.cfo` files, interoperable with the `cfo` CLI.
- **OpenPGP symmetric (password-based) encryption only, AES-256 only**, interoperable with GnuPG and OpenPGP.js.
- **age symmetric (passphrase-based) encryption only**, standard age v1 with the scrypt recipient and ChaCha20-Poly1305, interoperable with the `age` CLI.

Open it directly in a modern browser, or serve it over HTTPS/localhost. There
is no build step, no package manager, and no network dependency: the
stylesheets, scripts, and icon are all embedded in the one HTML file. **All
JavaScript is inline** — the app plus the vendored OpenPGP.js and
age-encryption libraries and the BIP39 English wordlist. There are no external script tags, ES-module
imports, CDN scripts, web fonts, or runtime downloads.

## Features

All formats use the same workflow: pick a format, enter or generate a key,
then encrypt or decrypt text or files (type, choose, or drag and drop).
Encryption is the default operation.

### Interface and accessibility

- **Dark / Light theme selector** in the header. The preference is remembered
  through a non-sensitive `localStorage` entry; no key or passphrase is stored.
- **25% larger typography** across the interface (the root font size is 125%
  of the browser default).
- **Solid input borders** instead of dashed outlines, plus stronger contrast
  tokens for text, borders, and accents. Success/error colours are deliberately
  softened.
- Each selected format has a single **full-width introduction paragraph**
  combining its history and security properties.
- Controls are split into labelled groups (Format, Mode, Tools, Theme;
  Generate and actions; Copy, Download, Continue) instead of one long row.
- On narrow screens the header collapses to a single compact row with a
  **Controls** toggle. The expanded control panel is dismissed after choosing
  a format or mode, and the header is not sticky on mobile.

### Auto-generated secret formats

Cipherforge keys, OpenPGP passphrases, and age passphrases can each be
generated in four formats. Every format is fixed at **at least 256 bits of
CSPRNG entropy** — there is no shorter or weaker option:

- **Base32 groups** (default): 32 random bytes as grouped RFC 4648 Base32 —
  **256 bits**.
- **Hex**: 32 random bytes as 64 lowercase hexadecimal characters — **256 bits**.
- **Base64url**: 32 random bytes as 43 unpadded URL-safe characters — **256 bits**.
- **24-word phrase**:
  - **Cipherforge:** a valid 24-word BIP39 mnemonic encoding the 32-byte key
    (256 bits of entropy plus an 8-bit checksum) — **256 bits**.
  - **OpenPGP / age:** 24 independently sampled words from the 2048-word BIP39
    English list — **264 bits**.

The chosen format is displayed in the generated-secret hint with its entropy.
Once a generated value is edited, the generated-strength claim is removed;
keys and passphrases typed by the user are used as entered and are not claimed
to have 256 bits of entropy. For Cipherforge, the browser accepts any of the
four formats when reading a key; the `cfo` CLI accepts the grouped Base32
representation, which remains the default.

### Cipherforge v9

- Raw binary `.cfo` and ASCII-armored (`.cfo.asc`) output and input.
- Keys may be entered as grouped RFC 4648 Base32 (the CLI form), 64-character
  hex, 43-character Base64url, or a 24-word BIP39 mnemonic. Generated keys are
  always 32 random bytes (**256 bits**).
- The same AES-256-GCM streaming segments, AAD, nonces, HKDF-SHA256 key
  derivation, trailer HMAC, key-commitment tag, and CRC-24 armor as `cfo`
  v11.0.0.
- A six-step verification pipeline and authenticated metadata display behind
  the "Show verification details" button, progress bar, and staged plaintext
  (nothing is shown or made downloadable until every verification step passes).

### OpenPGP (symmetric, AES-256 only)

- **Passphrase-based (symmetric) encryption only.** Public-key encryption and
  decryption, signing, and key management are intentionally not supported;
  public-key messages are rejected with a clear error.
- **AES-256 only.** The cipher policy is enforced before decryption; messages
  using AES-128, AES-192, or any other symmetric cipher are rejected.
- Uses RFC 4880-style SKESK v4 + SEIPD v1 with an MDC; iterated-and-salted
  SHA-256 S2K; no compression; no AEAD. This is interoperable with GnuPG 2.4
  and OpenPGP.js v6.
- Passphrase input is used **exactly as typed** (case and spaces count). Use
  the "Generate random passphrase" button with any of the four ≥256-bit
  formats above, or enter any passphrase you need for interoperability. A short
  passphrase is allowed with a visible warning.
- ASCII-armored `.asc` and raw binary `.pgp` output and input; drag/drop and
  file picker are supported. The armor CRC-24 is verified per RFC 4880 (over
  the decoded packet bytes); an absent CRC warns but still decrypts, and a
  mismatching CRC is rejected.
- Generated ASCII armor includes a GnuPG-style implementation identifier
  header: `Version: Multi-Format Encryptor`. GnuPG, OpenPGP.js,
  and this page accept it; it is display metadata and is not covered by the
  armor CRC.
- The verification pipeline shows armor/CRC, packet structure, S2K/SKESK,
  AES-256 cipher policy, SEIPD v1/MDC integrity, and literal data recovery,
  with parsed OpenPGP metadata.

### age (symmetric, scrypt only)

- **Passphrase-based (symmetric) encryption only.** The scrypt recipient is
  supported; X25519/hybrid/public-key and other recipient stanzas are
  rejected. A scrypt stanza mixed with any other stanza is rejected as
  required by the age specification.
- Uses the official age v1 format: scrypt (r=8, p=1, 32-byte wrap key) with a
  16-byte salt for the file key, header HMAC-SHA256, and the 64 KiB
  ChaCha20-Poly1305 STREAM payload. Encryption uses scrypt logN 18, the age
  default.
- Passphrase input is used **exactly as typed** (case and spaces count); the
  "Generate random passphrase" button offers the four ≥256-bit formats above.
  A short passphrase is allowed with a visible warning.
- ASCII-armored output uses strict PEM (`-----BEGIN AGE ENCRYPTED FILE-----`,
  base64 with padding) and downloads as `.age.asc`; raw binary output
  downloads as `.age`. Both are accepted for decryption, including drag/drop
  and file picker.
- The verification pipeline shows strict PEM armor, age header/stanza framing,
  scrypt-only recipient policy, scrypt file-key unwrap, header HMAC-SHA256,
  and payload STREAM authentication, with parsed age metadata.

## Limits

The browser edition holds the whole file in memory, so it is deliberately
bounded:

- At most **64 MiB of plaintext** per file in any format (the resulting
  ciphertext may be slightly larger).
- Cipherforge keys must decode to exactly **32 bytes**, matching what the CLI
  accepts.
- Armored input is capped to the Base64 expansion of the maximum ciphertext
  plus framing (about 85.5 MiB), and decoded ciphertext is still subject to
  the 64 MiB plaintext limit.
- Resource limits are enforced before expensive work: OpenPGP decompressed
  messages are capped, Argon2 S2K memory is capped at 256 MiB, and age
  decryption accepts scrypt work factors up to logN 18 (the age default) to
  keep browser memory bounded.

For larger Cipherforge files, use the streaming `cfo` CLI. For larger OpenPGP
files, use GnuPG; for larger age files, use the `age` CLI. The browser edition
is intended for the sizes stated above.

## Security notes

- All cryptography runs locally in the page. The page makes no fetch/XHR/
  WebSocket requests and declares `connect-src 'none'` in its CSP.
- The CSP pins the inline style and all three inline scripts (the app and the
  vendored age-encryption and OpenPGP.js builds) by SHA-256 hash, blocks every other resource
  type, and also allows `'wasm-unsafe-eval'` for OpenPGP.js's bundled optional
  Argon2 S2K WebAssembly implementation. It also requires Trusted Types for
  script sinks, and the app avoids `innerHTML`, `eval`, and inline handlers.
  No external fonts, images, scripts, or CDNs are used.
- Keys and passphrases are never written to storage or sent anywhere. The only
  persisted preference is the non-sensitive dark/light theme choice.
  Best-effort zeroing is applied to temporary byte buffers and decrypted
  session-key bytes; JavaScript strings and WebCrypto key handles cannot be
  wiped.
- The page code itself is part of your trusted computing base. If you serve
  it from a website, use HTTPS and appropriate response headers, or simply
  open the local file.

## Serving over HTTP

The page is designed to be opened as a local file; if hosted, serve it over
HTTPS and add response headers such as:

```text
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), hid=()
Cache-Control: no-store
```

Also send `Content-Security-Policy: frame-ancestors 'none'` as a header, since
`frame-ancestors` is ignored when delivered in a meta tag. The page's own CSP
meta tag continues to enforce the hash-pinned, network-free script and style
policy.

## Vendored third-party code

OpenPGP symmetric support uses **OpenPGP.js v6.3.3** (LGPL-3.0-or-later),
embedded verbatim (with only its trailing source-map comment removed) from
the npm package's `dist/openpgp.min.js` build. The license text is in
[`third-party/openpgp/LICENSE`](third-party/openpgp/LICENSE); provenance and
the vendored script hash are in
[`third-party/openpgp/NOTICE.md`](third-party/openpgp/NOTICE.md). Upstream
source: <https://github.com/openpgpjs/openpgpjs>.

age symmetric support uses **age-encryption v0.4.0** (BSD-3-Clause), the
official JavaScript implementation from FiloSottile/typage, bundled for the
browser with esbuild from its `Encrypter`, `Decrypter`, and `armor` exports.
Its MIT-licensed `@noble`/`@scure` dependencies are included in that bundle.
License texts are in [`third-party/age-encryption/LICENSE`](third-party/age-encryption/LICENSE)
and [`third-party/age-encryption/dependencies`](third-party/age-encryption/dependencies);
provenance and the vendored script hash are in
[`third-party/age-encryption/NOTICE.md`](third-party/age-encryption/NOTICE.md).
Upstream source: <https://github.com/FiloSottile/typage>.

The **24-word phrase** generator uses the MIT-licensed [BIP39 English
wordlist](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt),
embedded inline in the app (2048 words) and tracked in
[`third-party/bip39/english.txt`](third-party/bip39/english.txt) with
[`LICENSE`](third-party/bip39/LICENSE) and
[`NOTICE.md`](third-party/bip39/NOTICE.md). The page samples 24 independent
words from that list; it does not derive a BIP32 wallet seed from the phrase.

## Maintainer notes

The `<meta http-equiv="Content-Security-Policy">` tag pins:

- one SHA-256 hash for the exact text inside `<style>...</style>`;
- one SHA-256 hash for the vendored OpenPGP.js `<script>` block;
- one SHA-256 hash for the vendored age-encryption `<script>` block;
- one SHA-256 hash for the app `<script>` block.

After editing any of those blocks, recompute its SHA-256 digest (Base64) and
update the matching `script-src` / `style-src` hash, otherwise the browser
will refuse to execute the block. Do not add external scripts, stylesheets,
fonts, or images; keep the file self-contained. If updating a vendored
library build, also update its notice, license files, and CSP hash.

Run `node web/verify.mjs` after any edit. It is dependency-free and verifies
the CSP hashes, the three inline scripts, the absence of external
subresources/inline style attributes, the vendor notice hashes, and that the
embedded BIP39 wordlist is byte-for-byte identical to its tracked source file.

`web/.gitattributes` marks `cipherforge_web.html` as `-text` so Git does not
convert line endings on checkout: even a CRLF/LF change would alter the bytes
covered by the CSP hashes and stop the page from running.

## Tests

The full browser/interoperability test suite is tracked in
[`tests/`](tests/README.md). It launches the page in headless Chrome and
cross-checks it against the Go CLI, GnuPG, and the age CLI. See the test
README for prerequisites and commands (`node web/tests/run-all.mjs` runs the
fast suites in parallel, skips fixture setup when fixtures are current, and
offers `--slow` for the 64 MiB suites).
