# Cipherforge Studio (browser edition)

`cipherforge_web.html` is a single-file, offline browser tool for two formats:

- **Cipherforge v9** (binary v11) `.cfo` files, interoperable with the `cfo` CLI.
- **OpenPGP symmetric (password-based) encryption only, AES-256 only**, interoperable with GnuPG and OpenPGP.js.

Open it directly in a modern browser, or serve it over HTTPS/localhost. There
is no build step, no package manager, and no network dependency: the
stylesheets, scripts, and icon are all embedded in the one HTML file.

## Features

Both formats use the same workflow: pick a format, enter or generate a key,
then encrypt or decrypt text or files (type, choose, or drag and drop).
Encryption is the default operation.

### Cipherforge v9

- Raw binary `.cfo` and ASCII-armored (`.cfo.asc`) output and input.
- RFC 4648 Base32 keys in the CLI's grouped form. Generated keys are 32
  random bytes (256 bits).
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
  the "Generate random passphrase" button for a strong 256-bit random
  passphrase, or enter any passphrase you need for interoperability. A short
  passphrase is allowed with a visible warning.
- ASCII-armored `.asc` and raw binary `.pgp` output and input; drag/drop and
  file picker are supported. The armor CRC-24 is verified per RFC 4880 (over
  the decoded packet bytes); an absent CRC warns but still decrypts, and a
  mismatching CRC is rejected.
- The verification pipeline shows armor/CRC, packet structure, S2K/SKESK,
  AES-256 cipher policy, SEIPD v1/MDC integrity, and literal data recovery,
  with parsed OpenPGP metadata.

## Limits

The browser edition holds the whole file in memory, so it is deliberately
bounded:

- At most **64 MiB of plaintext** per file in either format (the resulting
  ciphertext may be slightly larger).
- Cipherforge keys must decode to exactly **32 bytes**, matching what the CLI
  accepts.
- Armored input follows the CLI's 256 MiB text cap, but decoded ciphertext is
  still subject to the 64 MiB plaintext limit.

For larger Cipherforge files, use the streaming `cfo` CLI. For larger OpenPGP
files, use GnuPG. The browser edition is intended for the sizes stated above.

## Security notes

- All cryptography runs locally in the page. The page makes no fetch/XHR/
  WebSocket requests and declares `connect-src 'none'` in its CSP.
- The CSP pins the inline style and both inline scripts (the app and the
  vendored OpenPGP.js build) by SHA-256 hash, blocks every other resource
  type, and also allows `'wasm-unsafe-eval'` for OpenPGP.js's bundled optional
  Argon2 S2K WebAssembly implementation. No external fonts, images, scripts,
  or CDNs are used.
- Keys and passphrases are never written to storage or sent anywhere.
  Best-effort zeroing is applied to temporary byte buffers and decrypted
  session-key bytes; JavaScript strings and WebCrypto key handles cannot be
  wiped.
- The page code itself is part of your trusted computing base. If you serve
  it from a website, use HTTPS and appropriate response headers, or simply
  open the local file.

## Vendored third-party code

OpenPGP symmetric support uses **OpenPGP.js v6.3.3** (LGPL-3.0-or-later),
embedded verbatim (with only its trailing source-map comment removed) from
the npm package's `dist/openpgp.min.js` build. The license text is in
[`third-party/openpgp/LICENSE`](third-party/openpgp/LICENSE); provenance and
the vendored script hash are in
[`third-party/openpgp/NOTICE.md`](third-party/openpgp/NOTICE.md). Upstream
source: <https://github.com/openpgpjs/openpgpjs>.

## Maintainer notes

The `<meta http-equiv="Content-Security-Policy">` tag pins:

- one SHA-256 hash for the exact text inside `<style>...</style>`;
- one SHA-256 hash for the vendored OpenPGP.js `<script>` block;
- one SHA-256 hash for the app `<script>` block.

After editing any of those blocks, recompute its SHA-256 digest (Base64) and
update the matching `script-src` / `style-src` hash, otherwise the browser
will refuse to execute the block. Do not add external scripts, stylesheets,
fonts, or images; keep the file self-contained. If updating the vendored
OpenPGP.js build, also update its notice, license, and CSP hash.

`web/.gitattributes` marks `cipherforge_web.html` as `-text` so Git does not
convert line endings on checkout: even a CRLF/LF change would alter the bytes
covered by the CSP hashes and stop the page from running.
