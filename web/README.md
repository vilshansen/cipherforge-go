# Cipherforge Studio (browser edition)

`cipherforge_web.html` is a single-file, offline encryptor/decryptor for
Cipherforge **format v9** `.cfo` files (binary v11). Open it directly in a
modern browser, or serve it over HTTPS/localhost. There is no build step, no
package manager, and no network dependency: the stylesheet, script, and icon
are all embedded in the one HTML file.

## Features

- Encrypt and decrypt text or files (type, choose, or drag and drop).
- Raw binary `.cfo` and ASCII-armored (`.cfo.asc`) output and input.
- RFC 4648 Base32 keys in the CLI's grouped form, or the same 32-byte key as
  raw hex. Generated keys are 32 random bytes (256 bits).
- Byte-level conformance with `cfo` v11.0.0 (format v9): the same AES-256-GCM
  segments, AAD, nonces, HKDF-SHA256 derivation, trailer HMAC, key-commitment
  tag, and RFC 4880 CRC-24 armor.
- A step-by-step verification pipeline, authenticated metadata display,
  progress bar, self-test, and staged plaintext (nothing is shown or made
  downloadable until every verification step passes).

## Limits

The browser edition holds the whole file in memory, so it is deliberately
bounded:

- At most **64 MiB of plaintext** per file (the resulting ciphertext may be
  slightly larger). The CLI streams files of any size in 1 MiB segments.
- Accepted keys are exactly **32 bytes**, matching what the CLI accepts.
- Armored input follows the CLI's 256 MiB text cap, but decoded ciphertext
  is still subject to the 64 MiB plaintext limit.

## Security notes

- All cryptography runs locally through Web Crypto (`crypto.subtle`). The page
  makes no fetch/XHR/WebSocket requests and declares
  `connect-src 'none'` in its CSP.
- The CSP pins the inline style and script blocks by SHA-256 hash and blocks
  every other resource type (`default-src 'none'`, no external fonts or CDNs).
- The key is never written to storage or sent anywhere. Best-effort zeroing is
  applied to temporary byte buffers; JavaScript strings and WebCrypto key
  handles cannot be wiped.
- The page code itself is part of your trusted computing base. If you serve
  it from a website, use HTTPS and appropriate response headers, or simply
  open the local file.

## Maintainer notes

The `<meta http-equiv="Content-Security-Policy">` tag contains two SHA-256
hashes: one for the exact text inside `<style>...</style>` and one for the
exact text inside `<script>...</script>`. After editing either block, recompute
its SHA-256 digest (Base64) and update the matching `style-src` / `script-src`
hash, otherwise the browser will refuse to execute the block. Do not add
external scripts, stylesheets, fonts, or images; keep the file self-contained.
