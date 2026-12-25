# Multi-Format Encryptor browser test suite

These are the tracked, reproducible tests for `web/cipherforge_web.html`.
They launch the real page in headless Chrome/Edge, exercise the UI, and
cross-check interoperability against the Go `cfo` CLI, GnuPG, and the `age`
CLI. The harness is currently Windows-first (it uses Git for Windows' GnuPG
path mapping and pywinpty to answer passphrase prompts).

## Prerequisites

- Node.js 22+ (uses the built-in `WebSocket` and `fetch`; no npm dependencies)
- A Chromium-based browser — auto-detected, or set `CHROME_PATH`
- Go toolchain — used by setup to build `.build/web-prod/cfo.exe`
- GnuPG 2.4+ (usually from Git for Windows at `C:/Program Files/Git/usr/bin/gpg.exe`).
  Override with `GPG_PATH` and `GPG_CONF_PATH` if needed.
- `age` and `age-keygen` CLI 1.4+ (auto-detected from PATH/WinGet). Override
  with `AGE_PATH` and `AGE_KEYGEN_PATH`.
- Python 3.12+ with `pywinpty`, used only to drive the interactive passphrase
  prompt of the age CLI:
  `python -m pip install --target .build/web-prod/pylibs -r web/tests/requirements.txt`
  Set `PYTHON_PATH` if `python` is not on PATH.

All generated fixtures, Chrome profiles, downloads, and test output go into
the gitignored `.build/web-prod/` work directory. Nothing in the repository is
modified by a test run.

## Run

From the repository root:

```powershell
# Run the fast suites in parallel (up to 4 workers). Fixtures are reused if
# present and current; setup runs automatically when they are missing or stale.
$env:PYTHON_PATH = 'C:/path/to/python.exe'; node web/tests/run-all.mjs

# Also run the three 64 MiB suites.
node web/tests/run-all.mjs --slow

# Set worker count, force fixture regeneration, or never regenerate fixtures.
node web/tests/run-all.mjs --jobs=2
node web/tests/run-all.mjs --setup
node web/tests/run-all.mjs --no-setup

# Just (re)generate fixtures.
node web/tests/setup.mjs

# Dependency-free static integrity check (CSP hashes, inline-only JS, notices).
node web/verify.mjs
```

`run-all.mjs` runs suites concurrently (four workers by default) and prints each
group's output with its elapsed time. `--fast` is accepted as an alias for the
default fast mode. It reuses existing fixtures unless they are missing or older
than a fixture generator; `--setup` forces regeneration and `--no-setup` always
reuses them. The setup builds the Go CLI, generates Cipherforge fixtures from
deterministic inputs and real `cfo` output, GnuPG OpenPGP fixtures (including
rejection fixtures), age fixtures (including X25519 non-symmetric and tamper
fixtures, plus one real age CLI fixture), and the OpenPGP decompression-bomb /
age work-factor hardening fixtures.

The age suite is the historical runtime bottleneck. Most age fixtures are made
with the same official `age-encryption` code at logN 14, and a test-only
`Encrypter` wrapper lowers most browser encryption round-trips to the same test
work factor. The suite still runs one real age CLI fixture through the browser
at logN 18, one production-default browser→age-CLI round-trip, and the optional
`--slow` 64 MiB age suite at the full production work factor.

## Test inventory

| File | Coverage |
|---|---|
| `cipherforge.test.mjs` | 365 checks: Go CLI ↔ browser for every Cipherforge fixture, armor/Base32 variants, text/file encryption, boundaries, handoff, tamper matrix |
| `openpgp.test.mjs` | 232 checks: GnuPG ↔ browser AES-256 SKESK/SEIPD, wrong passphrase, non-AES ciphers, tamper, empty/large files, generated passphrases |
| `age.test.mjs` | 281 checks: age CLI ↔ browser scrypt + ChaCha20-Poly1305 STREAM, raw/armored, policy rejection, wrong passphrase, tampering, empty/large files |
| `ui.test.mjs` | 47 checks: default Encrypt mode, format labels, no version labels, hidden details toggle, error visibility while collapsed, raw-hex/Base32 controls removed |
| `ui-refresh.test.mjs` | 53 checks: renamed product, dark/light theme + persistence, 25% larger fonts, solid borders, WCAG contrast thresholds, single full-width per-format intro paragraph, labelled control groups, OpenPGP `Version:` armor identifier, compact collapsible mobile header, 390px overflow check |
| `password-generator.test.mjs` | Four auto-generated formats (Base32, hex, Base64url, 24-word phrase) for Cipherforge keys and OpenPGP/age passphrases, ≥256-bit entropy labels, BIP39 mnemonic key validation, edit-invalidation, and actual Cipherforge/OpenPGP/age round-trips |
| `hardening.test.mjs` | OpenPGP decompression bomb + Argon2/resource limit, age scrypt logN cap, non-canonical age armor rejection |
| `offline.test.mjs` | Chrome network emulation offline: all three vendors inline, all three self-tests pass, zero external requests |
| `selftest-cipherforge.mjs` | Self-test button, downloads, clipboard handlers, visibility toggle, clear/invalidations |
| `selftest-openpgp.mjs` | OpenPGP self-test button + pipeline/badges/exceptions/network assertions |
| `selftest-age.mjs` | age self-test button + pipeline/badges/exceptions/network assertions |
| `smoke.mjs` | Quick headless-Chrome smoke test against the hello fixture |
| `max-size-cipherforge.mjs` / `max-size-openpgp.mjs` / `max-size-age.mjs` | 64 MiB round-trips in the browser with CLI cross-checks and oversize rejection (`--slow` includes these) |

Support files:

- `tools.mjs` — tool discovery/overrides (`CHROME_PATH`, `GPG_PATH`, `GPG_CONF_PATH`, `AGE_PATH`, `AGE_KEYGEN_PATH`, `PYTHON_PATH`)
- `cdp.mjs` — minimal Chrome DevTools Protocol harness (no dependencies)
- `age-node.mjs` — loads the inline age-encryption bundle for Node fixture generation and installs the test-only fast work-factor wrapper
- `age-cli-pty.py` — pywinpty driver for the interactive `age` passphrase prompt
- `make-cipherforge-fixtures.mjs`, `make-openpgp-fixtures.mjs`, `make-age-fixtures.mjs`, `make-hardening-fixtures.mjs`, `make-openpgp-bomb.mjs` — fixture generators
- `vendor-openpgp/openpgp.min.mjs` — test-only OpenPGP.js 6.3.3 ESM bundle used to inspect generated packets; see `vendor-openpgp/README.md` and `web/third-party/openpgp/LICENSE`

The page's own build-time CSP tools and implementation details are documented
in `web/README.md`; `web/verify.mjs` is the tracked dependency-free integrity
check and is run by `run-all.mjs`.
