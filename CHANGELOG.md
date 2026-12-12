# Changelog

## v11.0.0 (2026-12-12)

### Breaking

- **The on-disk format is now v9.** A v9 binary writes and reads v9 only; a v8
  file is rejected with exit code 3. v9 authenticates the complete 35-byte
  header — magic, version, suite, flags, salt and nonce prefix — with both the
  trailer HMAC and the key-commitment tag, and reduces the per-segment AAD to
  the 8-byte segment index (the plaintext length is implicit in AES-GCM and the
  salt already determines the file key). The file-key derivation context is
  unchanged; the trailer-HMAC and commitment contexts are bumped to v9 and v4.
  `FILEFORMAT.MD` documents the new layout and its standards mapping.

- **The deprecated `NewEncrypterWithParams` constructor is removed**, along with
  `ErrParamsUnsupported`. It existed only to reject v6 Argon2 parameters; with a
  generated 256-bit key there is no parameter block to configure, so
  `NewEncrypter` is the only constructor. `IsSecretError` is no longer exported:
  it only classified errors for the repair path, which is gone.

- **Automatic correction of a mistyped secret is removed.** A secret that does
  not authenticate a file is simply wrong: the CLI exits with code 2, the TUI
  returns to the secret screen, and nothing is retried. The `RepairSecret` API,
  `ErrNoRepair`, `DeriveKeysUnlocked`, the `-q`-suppressed correction notice, the
  results-screen corrected-secret box and the `FuzzRepairSecret` target are gone.
  The key-commitment tag still detects a wrong secret; it is no longer used to
  search for a right one.

### Changed

- **Internal simplification with no behaviour change.** The CLI and TUI now
  share one staged-output implementation (`publish.Stage`) and one output-path
  rule (`internal/naming`); the `.cfo` header and trailer are read and written
  through one set of helpers in `cipherforge`; the password prompt uses one
  byte-wise reader; the build tool is split into `main.go`, `build.go` and
  `package.go`; and dead helpers (`PrintHeader`, `PrintInfo`, the unused test
  capture helper) are removed.


## v10.0.0 (2026-12-12)

### Breaking

- **The secret is now a randomly generated 256-bit key, displayed as RFC 4648
  Base32.** The key is 32 bytes from the operating system CSPRNG and is used
  directly as HKDF input keying material — no character pool, no rejection
  sampling. The printable form is standard Base32 (`A-Z`, `2-7`) with a dash
  between every four characters: thirteen groups, 64 characters. On decryption
  the dashes and any whitespace are stripped and the text is Base32-decoded back
  to the key; anything that does not decode to exactly 32 bytes is rejected
  instead of being used as key material. Keys from the previous 52-character
  scheme are not valid under this one.

### Changed

- Mistyped-key repair now searches all 256 byte values, matching the new key
  space. A single wrong byte is still corrected; a mistyped base64 character can
  affect one or two key bytes, so repair helps in the one-byte case.

## v9.0.0 (2026-12-11)

### Breaking

- **All backwards compatibility is removed.** The secret is exactly the 52
  characters that are printed: no separators, no regrouping, no alternate or
  legacy key form, and no compatibility mode. Anything encrypted with v8.0.0 or
  with the interim dashed-key builds no longer decrypts; re-encrypt it with a
  fresh secret. v7 and earlier were already rejected by the format version.

### Changed

- **Generated secrets are a single 52-character string with no separators.**
  The alphabet is unchanged (`2-9`, `A-Z` minus `I/L/O`), so a secret carries
  ≈257.6 bits (52 × log₂31), above the 256-bit encryption key; 51 characters
  would be ≈252.7. Copy the secret as-is — it is used byte-for-byte for key
  derivation.
- **Typed secrets are uppercased.** Generated secrets are uppercase letters and
  digits, so case never carries information; typing one in lowercase works.
  Secret files are read exactly as stored.

### Fixed

- **The text screen follows the terminal width, and oversized pastes are no
  longer silently truncated.** The textarea was fixed at 70 columns, so it
  overflowed terminals narrower than 72 and left only 68 usable columns on an
  80-column terminal — exactly the width of an armored line, so pasted armor
  always soft-wrapped. It now sizes with the terminal (clamped, leaving room for
  the scrollbar). Separately, a paste longer than the 100,000-character limit
  was cut off by the textarea's `CharLimit`, which removed the end of an armored
  message and surfaced as "armor checksum mismatch (corrupt or altered input)" or
  illegal base64. A paste that would exceed the limit is now refused as a whole,
  the screen says so and points at the file screen, and `ctrl+s` will not
  continue after a refused paste. `ctrl+s` still accepts a paste that fits
  exactly.

## v8.0.0 (2026-12-11)

### Breaking

- **File format v8; v7 files are not readable.** The version byte is checked
  before any key derivation, so a v7 archive is rejected as an invalid format
  (exit code 3) rather than guessed at. There is no dual-format path: keep a
  v7.2.3 binary or re-encrypt old archives.
- **`NewEncrypterWithParams` with non-nil parameters now fails.** A v6 caller
  passing Argon2id parameters received no error and no KDF at all; `Encrypt` now
  returns `ErrParamsUnsupported`. The function is deprecated in favour of
  `NewEncrypter`.
- **`Encrypter.Encrypt` rejects secrets shorter than 32 bytes** with
  `ErrWeakSecret`. File keys come from HKDF, which does not stretch a passphrase.
  The `cfo` CLI always generates a 262-bit secret, so it is unaffected.
- **Exit codes are now distinct.** 1 remains usage/I-O, 2 means the secret did
  not authenticate the file, 3 means the file is not a valid `.cfo` or is
  corrupt/tampered. Scripts that treated every failure as 1 still work; scripts
  that want the distinction can now use it.

### Added

- **`-s/--secret-file <file>`** reads the decryption secret from a file, keeping
  it out of shell history and terminal scrollback. Trailing CR/LF is stripped;
  everything else is used byte-for-byte. On Unix a warning is printed if the file
  is readable by other users.
- **Clipboard auto-clear in the TUI.** A copied secret is removed from the
  clipboard after 30 seconds, but only if the clipboard still holds that exact
  secret — a later, unrelated copy is never overwritten.
- **Dedicated commitment key.** v8 derives 96 bytes from HKDF and uses
  `commitKey` (bytes 64:96) for the key-commitment tag, so it no longer
  publishes a MAC under the AES-GCM key.
- **AAD binds the file salt.** Segment AAD is now
  `index || plaintextLength || salt` (32 bytes), tying each segment to its file.
- **CI pipeline** (`.github/workflows/ci.yml`): build/vet/test on Linux and
  Windows, gofmt check, `govulncheck`, 30-second fuzz runs for `FuzzDecrypt` and
  `FuzzRepairSecret`, and a reproducibility job that builds twice and compares
  hashes.
- **Fuzz targets** `FuzzDecrypt` and `FuzzRepairSecret`, with valid-file seeds.

### Build system

- **One build implementation for every platform.** `tools/build` (Go) replaces
  the duplicated `build-all.sh` / `build-all.ps1` pair. Those scripts began as
  independent implementations that had drifted: only the shell version produced
  checksums, a source archive and compressed binaries, so a Windows release build
  silently omitted all three.
- **The shell and PowerShell build scripts are gone.** Once every feature lived
  in the Go tool, `build-all.sh`, `build-all.ps1`, `clean-cache.sh` and
  `clean-cache.ps1` were deleted rather than kept as wrappers;
  `go run ./tools/build` (and `-clean-cache`) is the only entry point, so there
  is nothing left that can drift out of sync.
- **The build refuses an unsafe `-dist`.** Since the tool removes the output
  directory recursively, `-dist .`, `-dist ..` or any other ancestor of the
  repository is now rejected, restoring a guard the old shell script had.
- **The integration suite is Go, not bash.** `tools/build/integration.go`
  replaces `test/test.sh` and runs the freshly built binary through 15 end-to-end
  checks (round-trips, multi-file, stdin/stdout, tamper/truncation, wrong secret,
  atomic publication, quiet mode, secret files, killed-mid-encryption) using only
  the standard library — no `dd`, `timeout`, `sha256sum` or bash dependency, and
  it works identically on Windows, macOS and Linux.
- **The version is defined once.** The build tool reads `var Version` from
  `cmd/cfo/main.go` instead of carrying two extra copies (the release runbook
  previously required editing three files).
- **Windows and Unix builds now produce identical artifacts.** Before the
  rewrite they did not, which is why a Windows release build was missing
  checksums and the source archive.
- UPX compression is skipped for macOS binaries (it breaks Mach-O code
  signatures), and `-no-compress` disables it entirely.
- CI gained an integration job that runs the build tool, so the suite is
  exercised on every push.

### Changed

- **Generated secrets are uppercase letters and digits only.** The pool is now
  `2-9` plus `A-Z` minus `I`, `L`, `O` — 31 symbols — with both members of every
  confusable pair (`0`/`O`, `1`/`I`/`L`) removed, so a secret can be read aloud
  or transcribed without ambiguity. The length rises from 45 to 53 characters to
  keep the same strength: 53 × log₂31 ≈ 262.6 bits, against the previous
  45 × log₂57 ≈ 262.5. Displayed with separators a secret is now 63 characters
  and ends in a three-character group. Existing archives are unaffected —
  secrets are opaque key material, and previously issued ones still decrypt.

### Security

- `-q/--quiet` now suppresses the corrected-secret notice, which previously put
  a bearer credential into logs and CI transcripts even in quiet mode.
- Armored input is bounded at 256 MiB before decoding (`armor.DecodeReader`), so
  an oversized message can no longer exhaust memory before authentication.
- Staged plaintext is overwritten before removal (`publish.WipeAndRemove`), and
  published files are `fsync`ed before the atomic rename so a crash cannot leave
  a truncated file under the final name.
- The decoder enforces AES-GCM's per-key invocation bound (`MaxSegments`, 2^32);
  the encoder applies the same ceiling.

### Fixed

- **An empty command-line argument no longer panics.** `cfo -e ""` (an unset
  shell variable) crashed with `index out of range [0] with length 0`; it is now
  a usage error.
- **Derived keys release their page locks.** `crypto.WipeKey` zeroes a key and
  calls `munlock`/`VirtualUnlock`; previously every derived key left its page
  pinned for the process lifetime, including each candidate tested by a
  `RepairSecret` search.
- **`macKey` is wiped on every `Encrypt` error path**, not just on success, and
  plaintext segment buffers are wiped after use.
- **`-o -` keeps stderr to a single line.** The generated secret was written to
  stderr together with the save-secret reminder, so a script doing
  `cfo -e file -o - 2> secret.txt` produced a two-line file that `-s` would then
  reject. The reminder is suppressed whenever the secret itself is on stderr
  (and under `-q`), making that stream a clean secret channel.
- **Decrypting to stdout no longer requires a writable system temp directory.**
  The staged plaintext was created with `os.CreateTemp("", …)`, so a hardened or
  sandboxed environment that denies write access to `%TEMP%` failed the whole
  decryption with "cannot create temp file for atomic decrypt: Access is
  denied". Staging now falls back to the working directory when the temp
  directory is unusable, and still removes (and wipes) the file afterwards.

### Documentation

- Removed ~130 lines of dead Argon2id code and the unused `MaxArgon2*` constants
  from `internal/format`, and corrected the `HeaderSize` comment (35 bytes, not
  47).
- Documentation realigned with the v8 code: `ARCHITECTURE.MD` now shows the
  32-byte salted AAD, three derived keys and v8 format; a duplicated
  key-derivation paragraph was removed from `CRYPTODESIGN.MD`; `README.MD`
  documents the overwrite rule when decrypting and the single-line stderr secret
  channel; the `RELEASE.MD` smoke test was corrected (it decrypted onto the
  existing plaintext and diffed a file that was never created).
- `FILEFORMAT.MD` and `CRYPTODESIGN.MD` specify v8: 96-byte derivation, the
  three keys, the salted AAD, the v8/v3 context strings, and the clean break from
  v7.
- `README.MD` documents exit codes, `-s/--secret-file`, clipboard auto-clear, the
  exact plaintext-size leak, and that integrity is not provenance and there is no
  rollback protection.

### Tests

- **Unit-test output is streamed.** The build tool used to capture `go test`
  and print a single line when it finished, so the first (uncached) run looked
  frozen for tens of seconds. Package results now appear as they complete, with
  elapsed time, and `-verbose` passes `-v` through for per-test output.
- **The integration suite runs in the build tree, not `%TEMP%`.** Its fixtures
  and ciphertext now live under `dist/.integration/work`, and a failed run keeps
  that directory for inspection. This avoids hardened Windows setups where a
  child process is denied write access inside the system temp directory even
  though the build itself created the fixtures there — which surfaced as
  "Access is denied" on every encrypt.
- **The slowest tests were trimmed.** The text-limit tests pushed a real
  100,000-character value through the textarea on every render (5.6 s for one
  test); they now lower the cap for the duration of the test. `RepairSecret`
  derives its candidate keys without `mlock`/`VirtualUnlock` syscalls, which
  took its search test from ~2 s to ~0.6 s. Forced full-suite runtime dropped
  from ~21 s to ~12 s on this machine.
- Added a crafted-file mutation suite (`pkg/cipherforge/crafted_test.go`)
  covering segment reordering, duplication, splicing, truncation, header
  substitution, trailer tampering, key-commitment tampering, appended bytes, the
  segment-count bound and the salted AAD, plus a seeded single-bit-flip sweep
  asserting the decoder never panics and never accepts a modified file.
- Added regressions for the empty-argument panic, quiet-mode secret suppression,
  the secret-length floor, the deprecated constructor, bounded armor decoding,
  staged-plaintext cleanup, exit-code mapping, `--secret-file`, v7 rejection and
  clipboard auto-clear semantics.

## v7.2.3 (2026-09-13)

### Fixed

- **The terminal UI re-checks the output path before publishing, as the CLI
  already did.** v7.2.2 fixed the CLI only. The TUI has its own staging and
  rename path, and it replaced whatever was at the output path when the
  operation finished. The overwrite-confirmation screen stops the TUI from
  replacing a file it can see at submit time, but a file created *after* that
  point — by another process, a synchronisation client, or a second run — was
  still replaced with no prompt (CF-2026-05).
- **The corrected secret is wiped on the TUI's repair path.** Both TUI repair
  call sites turned the repaired secret into a display string and left the byte
  slice to the garbage collector, while the CLI zeroed its equivalent. They now
  match (CF-2026-06).
- **A dangling symlink at the output path is no longer silently replaced.** The
  existence check followed the link, so a symlink whose target was missing looked
  like a free path and was renamed over, destroying the link itself. It is now
  treated as an existing file: refused without force, replaced with it.

### Changed

- **The overwrite rule now lives in one place.** `internal/publish` holds the
  single implementation of "move the staged file into place, unless something is
  already there", and both `cmd/cfo` and `internal/tui` call it, so the two front
  ends cannot drift apart again. Consent stays explicit in both: `-f` on the
  CLI, the overwrite-confirmation screen in the TUI. Without consent, a file that
  appears at the output path while a long operation runs is left untouched and
  the operation reports it.
- The final check and the move remain two operations, so the race window is
  narrowed to microseconds rather than eliminated. Closing it needs an atomic
  "rename only if absent" that `os` does not expose portably.

### Documentation

- ARCHITECTURE lists `internal/publish` and describes why the TUI and the CLI
  share it.

## v7.2.2 (2026-09-13)

### Security

- **Reading a secret no longer leaves copies behind that cannot be wiped.** The
  buffer that collects a secret is now pre-allocated, so typing or piping one
  never grows the slice: growth abandons the previous array on the heap with a
  prefix of the secret in it, and only the final slice was ever zeroed. The
  piped-input path also no longer uses a buffered reader, whose internal buffer
  held a second copy of the secret that could not be wiped at all (CF-2026-01).
- **A file created at the output path during a long operation is no longer
  silently replaced.** The destination is re-checked immediately before the
  staged file is moved into place, shrinking the window from the length of the
  whole encryption or decryption to a few microseconds (CF-2026-04).

### Added

- **The terminal UI asks before overwriting an existing file.** The CLI has
  always required `-f`, but the TUI replaced files without asking, so decrypting
  `archive.txt.cfo` while `archive.txt` still existed destroyed the original with
  no warning. It now shows a confirmation that defaults to Cancel, with `y` to
  overwrite and `n` or `Esc` to return to the secret screen with the typed secret
  intact.

### Changed

- **The generated secret's byte slice is zeroed** as soon as it has been copied
  into the string used to render it on the TUI secret screen.

### Documentation

- README and the TUI results screen state that clipboard copies of a secret are
  not cleared automatically, and README documents the overwrite confirmation and
  its keys.
- CRYPTODESIGN records that HKDF-SHA256 is a key-expansion function, not a
  password-stretching function: it offers no brute-force resistance against a
  low-entropy input, so its use here depends on the secret being ~262 bits of
  CSPRNG output. A future passphrase mode must be routed through a memory-hard
  KDF (Argon2id) and must never reach `DeriveKeys` directly.
- CRYPTODESIGN's memory-handling section documents the two places where
  unzeroable secret copies are accepted by design: the immutable render string
  and the system clipboard.

## v7.2.1 (2026-09-13)

### Changed

- **The terminal UI now corrects a mistyped secret too.** The single-edit
  correction added in v7.2.0 was CLI-only: the TUI reported "Wrong password or
  corrupt input" and sent the user back to retype. It now retries with the
  corrected secret and shows it on the results screen, where `c` copies it to
  the clipboard.
- **CLI correction notice reworded.** It said "a one-character correction",
  which misdescribes a transposition (two characters swapped) and a deletion or
  insertion (which change the length). It now says "a single-edit correction".
- **Secret terminology in the TUI.** The results screen and the retry message no
  longer say "password"; the generated value is labelled as a secret.

### Documentation

- README, ARCHITECTURE, and CRYPTODESIGN describe the correction feature, its
  limits, and the fact that the key-commitment tag is public file data.

## v7.2.0 (2026-09-13)

### Added

- **Automatic correction of a mistyped secret.** When decryption fails because
  the supplied secret contains a single supported transcription error, the CLI
  searches substitution, adjacent transposition, deletion, and insertion
  variants of it, testing each against the file's 256-bit key-commitment tag. A
  candidate is tested with one key derivation and one HMAC and the payload is
  never read, so the exhaustive search takes about 54 ms. When a variant
  authenticates, decryption continues with it and the corrected secret is
  reported on stderr, keeping secret-recovery diagnostics separate from normal
  data output. A match reproduces a 256-bit tag, so a false positive would
  require a collision in HMAC-SHA256.
- **`cipherforge.RepairSecret`** exposes the same single-edit search to library
  callers.

### Documentation

- README, ARCHITECTURE, and CRYPTODESIGN document the correction behavior and its
  limits; ARCHITECTURE lists the new source file.

## v7.1.0 (2026-09-13)

### Changed

- **Generated secrets are now 45 characters, printed in dash-separated groups of
  five.** 45 is the smallest multiple of five whose keyspace still clears 256
  bits (~262 bits of entropy), and the grouping makes a long secret far easier
  to read aloud or transcribe without losing your place. The separators are part
  of the secret, so it is entered exactly as displayed.
- **Secrets generated by earlier releases keep working.** The file format never
  depended on the secret's length — any secret still derives the same keys — so
  existing `.cfo` files decrypt with the secret you saved.

### Documentation

- **Cryptographic documentation was aligned with the v7.1.0 secret model.**
  README, ARCHITECTURE, and CRYPTODESIGN now describe the generated secret
  rather than a human-chosen password, use the v7 key-commitment context, and
  distinguish the generic library's streaming output from the CLI's staged,
  publish-only-on-success behavior.

## v7.0.1 (2026-09-13)

### Fixed

- **Encryption to stdout no longer discloses the generated secret.** With
  `-o -` the ciphertext and the generated secret were both written to stdout,
  so capturing the stream (for example `cfo -e file -o - > out.cfo`) also
  captured the secret needed to decrypt it. The secret is now written to stderr
  whenever stdout carries the ciphertext.
- **Decryption to stdout no longer emits plaintext before the whole file has
  authenticated.** Segments carry individual AES-GCM tags, so a modified later
  segment previously failed only after the earlier plaintext segments had
  already been streamed to stdout. Plaintext is now staged in a temporary file
  and released to stdout only once the entire payload has authenticated; a
  corrupted ciphertext therefore produces no output at all.

### Documentation

- Library docs state that callers publishing decrypted output to a live
  consumer must stage it, and README documents the stdout behaviour.

## v7.0.0 (2026-09-13)

### Changed

- **Removed Argon2id — keys are derived directly with HKDF-SHA256.** The
  encryption secret is already high-entropy machine-generated material, so the
  header no longer carries KDF parameters and shrank from 47 to 35 bytes.
- **Encryption no longer accepts a password.** The `-p` / `--password` flag has
  been removed. Every encryption generates a 64-character secret from the OS
  CSPRNG and prints it once; store it, there is no recovery mechanism.
- **The TUI skips secret entry when encrypting.** File and text encryption go
  straight from the picker to the results screen, which shows the generated
  secret. Decryption still prompts for it.
- **New domain-separation contexts.** The trailer HMAC and key commitment now
  use `cipherforge-trailer-hmac-v7-aes256-gcm` and `cipherforge-commitment-v2`,
  and the trailer HMAC no longer commits to KDF parameters.
- **Documentation rewritten for v7** across README, ARCHITECTURE, CRYPTODESIGN,
  and FILEFORMAT.

### Removed

- **The batch master-key API.** `NewEncrypterWithMasterKey`,
  `NewEncrypterWithMasterKeyParams`, and `crypto.DeriveMasterKey` are gone;
  there is no longer a separate Argon2 master-key tier to pre-derive.
- **Support for v6 and earlier `.cfo` files.** Re-encrypt them with a v6 build
  before upgrading.

## v6.0.1 (2026-09-12)

- **Reject nonzero reserved header bytes.** Reserved Argon2 fields are now
  validated as canonical format bytes instead of being silently ignored.
- **Validate custom KDF parameters before encryption.** Invalid parameters no
  longer produce files that the decoder cannot read.

## v6.0.0 (2026-09-12)

- Replaced XChaCha20-Poly1305 with AES-256-GCM using the Go standard library.
- Introduced the clean v6 format: 47-byte self-describing header, suite ID,
  4-byte nonce prefix plus 8-byte segment counter, and 72-byte authenticated
  trailer.
- Existing v5/XChaCha files are intentionally not supported. Re-encrypt them
  before using this release.
- Retained Argon2id, HKDF-SHA256 key separation, per-segment AAD, trailer HMAC,
  and key commitment.

## v5.1.0 (2026-08-22)

### Added

- **Scrollable results text view.** Long encrypted/decrypted output is shown in
  a box with a scrollbar in the right gutter; the box hugs its content so short
  output stays compact. Scroll with `↑`/`↓`, `Enter`, `j`/`k`, `PgUp`/`PgDn`,
  `Home`, or `End`.

- **Input screen scrollbar and paging.** The text input shows the same
  scrollbar once the text overflows the visible area, and `PgUp`/`PgDn` page
  through long input.

- **Discard confirmation on text input.** Pressing `Esc` with text typed now
  asks for confirmation (`y` discards, `n`/`Esc` keeps editing); an empty input
  still returns to the menu immediately.

- **Maximum message length notice.** Text input is capped at 100,000
  characters; a notice appears at the bottom of the screen when the limit is
  reached.

### Changed

- **Left margins aligned on the results screen.** The output and password boxes
  now start at the same column as their labels.

- **Consistent spacing on the results screen.** The output box has breathing
  room above and below, a blank line separates the screen title from the
  heading, and two blank lines of padding sit at the top of every screen.

- **Paste performance.** The scroll/geometry calculations no longer re-wrap the
  whole input with an expensive word-wrap render, so pasting long text is
  noticeably faster.

- **Armor `Version:` header reflects the app version.** Encrypted armor now
  emits `Version: Cipherforge 5.1.0` instead of the hard-coded format marker,
  matching GPG's armor convention.

## v5.0.5 (2026-08-21)

### Changed

- **Atomic writes are now the default** for both encryption and decryption (CLI
  and TUI). Output is written to a temporary file and atomically renamed into
  place, so a failed or interrupted operation never leaves partial output at
  the final path. The `-a`/`--atomic` flag has been removed.

- **CLI help header now shows the git commit hash** after the version number,
  matching the TUI menu.

## v5.0.4 (2026-08-20)

### Changed

- **Text input screens show a single clean title.** Removed the duplicate prompt
  line and the colon/em-dash suffix; headings are now title-cased
  ("Enter Text to Encrypt" / "Paste Base64-Encoded Ciphertext").

- **Ctrl+C no longer quits the application.** It is ignored on every screen.

- **`q` quits only from the main menu.** On the progress and results screens,
  `q` no longer exits; use Esc/Enter to return to the menu first.

- **Decrypted text wraps to a fixed width.** The decrypted output box now
  matches the encrypted output width, so left and right margins align.

- **Shortened the generated-password reminder label.**

## v5.0.3 (2026-08-20)

### Fixed

- **Esc after confirming text input returned to the file picker.** Pressing Esc
  on the password screen in text mode (encrypt/decrypt text) now returns to the
  text input screen instead of the file picker. `textMode` is also reset
  correctly when starting file operations, preventing stale state from
  leaking between menu selections.

- **Error screen left the text input unresponsive.** After dismissing an error
  (for example, confirming an empty input), the text input screen is now
  re-initialized so the cursor blinks and accepts input again. Pressing `q` on
  the error screen now dismisses the error instead of quitting the app.

## v5.0.2 (2026-08-20)

### Changed

- **Reproducible, fully static release binaries.** The build scripts now
  compile every platform with `CGO_ENABLED=0`, `-trimpath`, and
  `-buildvcs=false`, producing self-contained executables with no libc/CGo
  runtime dependency.

- **Offline vendoring on demand.** The build scripts gained a `--vendor`
  (Unix) / `-Vendor` (PowerShell) flag that runs `go mod vendor` to snapshot
  dependencies into a local, git-ignored `vendor/` directory. When `vendor/`
  is present the build runs fully offline (`GOTOOLCHAIN=local`,
  `GOPROXY=off`, `-mod=vendor`); otherwise it falls back to normal module
  resolution. The `vendor/` tree is intentionally not committed to the
  repository.

### Fixed

- **`build-all.ps1` no longer leaks Go environment variables.** The script now
  restores `GOOS`/`GOARCH`/`CGO_ENABLED`/`GOPROXY`/`GOTOOLCHAIN`/`GOFLAGS` on
  exit, so running it no longer leaves the shell targeting the last platform
  built.

- **`git` is no longer required to build.** The commit stamp falls back to
  `unknown` and the source archive falls back to `tar` when git is not
  available.

### Documentation

- README.MD build instructions updated to describe the static, reproducible
  build and the optional offline vendoring workflow.

## v5.0.1 (2026-08-09)

### Fixed

- **Documentation corrected throughout.** Removed stale v4 references from
  FILEFORMAT.MD, CRYPTODESIGN.MD, ARCHITECTURE.MD, and README.MD. All
  documents now consistently describe the v5-only format: 72-byte trailer,
  137-byte minimum file size, `cipherforge-trailer-hmac-v5` HMAC context,
  and key commitment in the "Protected" list. The pseudocode decryption
  algorithm includes the key-commitment verification step.

## v5.0.0 (2026-08-09)

### Changed

- **v5 is now the only supported format.** v4 backward compatibility has
  been removed. The decoder strictly requires v5 files. v4 files must be
  re-encrypted with Cipherforge 4.2.0 before upgrading.

- **Simplified trailer handling.** The trailer is always 72 bytes: 8 bytes
  segment count + 32 bytes HMAC-SHA256 + 32 bytes key-commitment tag. The
  HMAC context string is always `cipherforge-trailer-hmac-v5`.

- **Key commitment is always verified.** The 32-byte key-commitment tag
  (`HMAC-SHA256(encKey, "cipherforge-commitment-v1" || fileSalt)`) is
  computed and verified in constant time on every decrypt. There is no
  code path that skips this check.

### Removed

- **v4 backward compatibility.** The decoder no longer accepts v4 files.
  The `V4TrailerSize` constant and the version-switching logic in `Decrypt`
  have been removed. The `computeTrailerHMAC` function no longer takes a
  version parameter.

- **`TestV4BackwardCompatibility`** test.

### Documentation

- Updated all documents (FILEFORMAT.MD, CRYPTODESIGN.MD, ARCHITECTURE.MD,
  README.MD) to reflect v5-only format. Pseudocode decryption algorithm
  updated to include the key-commitment verification step. Trailer size
  and minimum file size updated throughout.

## v4.2.0 (2026-08-09)

### Added

- **Key commitment (file format v5).** A 32-byte HMAC-SHA256 key-commitment
  tag is appended to the trailer, computed as
  `HMAC-SHA256(encKey, "cipherforge-commitment-v1" || fileSalt)`. This proves
  that a file was encrypted with a specific key, preventing an attacker from
  crafting a ciphertext that decrypts under two different passwords. The
  trailer HMAC context string is now version-specific
  (`cipherforge-trailer-hmac-v4` / `cipherforge-trailer-hmac-v5`) to prevent
  cross-version splicing attacks.

- **Backward compatibility.** v5 decoders accept both v4 (40-byte trailer,
  no key commitment) and v5 (72-byte trailer, with key commitment) files.
  Encryption always produces v5 output.

- **Cryptographic design documentation (`CRYPTODESIGN.MD`).** Comprehensive
  reference covering algorithm selection rationale, parameter choices,
  two-tier KDF architecture, nonce management, authentication design,
  memory safety, post-quantum considerations, and key commitment analysis.
  Includes links to all relevant RFCs and standards.

- **Documentation overview in README.** New documentation section with a
  summary of all project documents and suggested reading order.

### Changed

- **File format version bumped to v5.** The on-disk format is unchanged
  except for the 32-byte key-commitment tag appended to the trailer.
  Header layout (65 bytes) and payload format are identical to v4.

## v4.1.2 (2026-08-04)

### Added

- **Architecture documentation (`ARCHITECTURE.MD`).** Comprehensive reference
  covering directory layout, layered architecture, data flow diagrams,
  cryptographic design rationale, TUI screen flow, and dependency
  justification.

## v4.1.1 (2026-08-02)

### Added

- **TUI unit tests (`internal/tui/tui_test.go`).** Tests for `wrap64`,
  `buildResults`, and `deriveOutputPath`.
- **Base64 round-trip test in `pkg/cipherforge`.** Full encrypt → base64 →
  decode → decrypt cycle.

### Changed

- **Dropped ~70 lines of Java tutorial comments** from `internal/crypto/crypto.go`.
  Kept memory security caveat and `KeepAlive` explanation.
- **Corrected character count comment** from 58 to 57 in the character pool.

### Fixed

- **Base64 encrypt performance.** Added `bufio.Writer` with 1 MB buffer;
  throughput improved from ~1 MB/s to expected speed.
- **Decrypt failure now allows retry.** Wrong password redirects back to the
  password screen instead of exiting to the main menu.
- **Text output truncation on results screen.** Long encrypted/decrypted text
  now truncated at 100 characters with a copy hint.

## v4.1.0 (2026-08-01)

### Added

- **Full-screen terminal UI (TUI).** Running `cfo` without flags launches an
  interactive interface with keyboard-driven navigation. Built on Bubble Tea
  (pure Go, statically linked, no system dependencies).
  - Main menu with numbered shortcuts (1–5)
  - File picker with type-ahead search
  - Password entry with auto-generate checkbox and clear-text display
  - Live progress bar with bytes processed, speed, and elapsed time
  - Results screen with auto-generated password display and clipboard copy
  - Encrypt/decrypt text mode for copy/paste workflows with base64 output
  - Wrong password retry without restarting the workflow
- **Base64 transport wrapper (`-b` / `--base64`).** Encrypt output can be
  wrapped in RFC 4648 base64 for easy copy/paste. Decrypt accepts base64-
  encoded `.cfo` data.
- **Interactive mode flag (`-i` / `--interactive`).** Forces TUI launch even
  when CLI flags are present.
- **Clipboard copy shortcuts.** `c` copies auto-generated password, `Shift+c`
  copies encrypted/decrypted text output.

### Changed

- **Entry point restructured.** `main()` now routes to TUI (`runInteractive`)
  or CLI (`runCLI`) based on flags and terminal state. No flags + interactive
  terminal = TUI. Flags present = CLI.
- **`-e` / `-d` no longer required** when running interactively.
- **Build version bumped to 4.1.0.**

## v4.0.0 (2026-07-26) — BREAKING CHANGE

### ⚠️ Breaking Changes

**v4 files are not compatible with v3 or earlier.** This release removes all
backwards compatibility with legacy formats. Only v4 files are accepted for
decryption. The v4 trailer HMAC uses context string
`cipherforge-trailer-hmac-v4`. v3 and earlier files must be decrypted with
Cipherforge 3.3.2 and re-encrypted with v4.

### Removed

- **All v1/v2 backwards compatibility.** `DeriveKeys`, `DeriveKey`,
  `GenerateNonce` removed from `internal/crypto`. `PayloadOffset`,
  `V1HeaderSize`, v1/v2 HMAC context strings removed from `internal/format`.
  `trailerHMACContext` removed from `pkg/cipherforge`.
- **Version range checks in Decrypt.** Decrypt now accepts only exact
  version match (v4), not a range from v3 upward.

### Changed

- **File format version bumped to 4.** `FileVersion` = 4.
- **Magic signature corrected** to 9 bytes (`\xC1PHRF0RGE`), properly
  encoding "Cipherforge" with the final 'E'.
- **Trailer HMAC context** changed to `cipherforge-trailer-hmac-v4`.

## v3.3.2 (2026-07-19)

### Fixed

- **Cross-compilation broken by multi-file package.** `build-all.sh` and
  `build-all.ps1` compiled `cmd/cfo/main.go` as a single file, missing the
  new `params.go`. Changed to `./cmd/cfo/` (package path).

### Changed

- **Argument parsing extracted to `params.go`.** `getParameters()` now returns
  a `params` struct instead of 8 separate values. `resolvePasswordInteractive`
  moved alongside it.
- **Deduplicated crypto helpers.** `randRead()` shared by `GenerateSalt`/
  `GenerateNonce`; `splitKeyPair()` shared by `DeriveKeys`/`DeriveKeysFromMaster`.
- **Deduplicated trailer HMAC.** `trailerHMACContext()` eliminates copy-pasted
  v2/v3 branches.
- **`Encrypt` split into `writeHeader` and `encryptSegments`.**
- **`CharacterPool` exported from `internal/crypto`** — removes duplicate
  definition in `cmd/cfo/main.go` and `crypto_test.go`.
- **`FastTestParams()` added to `internal/format`** — shared by all test files.
- **Error wrapping added to `WriteUint64`/`WriteUint32`/`ReadUint64`/`ReadUint32`.**
- **`PrintSuccess` removed** (empty function); `ReadPasswordFromTerminal` uses
  `TrimSuffix` instead of `TrimRight`.
- **`ErrAuthenticationFailed` sentinel error** in `pkg/cipherforge`.

## v3.3.1 (2026-07-18)

### Fixed

- **CLI exits with non-zero code on failure.** `main()` now calls `os.Exit(1)`
  when any file operation fails. Previously errors were printed but the process
  always exited 0, which caused integration tests (and scripts relying on exit
  codes) to miss authentication failures.
- **Decrypt no longer requires `.cfo` extension.** Files created with `-o`
  (custom output names) could not be decrypted because `processFile` rejected
  inputs missing the `.cfo` suffix. The check was removed — trailer HMAC
  verification provides real authentication regardless of filename.
- **Non-`.cfo` decrypt output no longer overwrites input.** `deriveOutputPath`
  now appends `.dec` when the input does not end with `.cfo`, preventing the
  decryptor from truncating its own input.

### Changed

- **Build scripts handle missing CGO gracefully.** `build-all.sh` and
  `build-all.ps1` now check `go env CGO_ENABLED` before using `-race`. When CGO
  is unavailable (e.g. Windows without mingw-w64), tests run without the race
  detector and a warning is printed.
- **PowerShell build script now runs unit tests.** `build-all.ps1` previously
  skipped testing entirely.

## v3.3.0 (2026-06-26)

### Added

- **Stdin/stdout support via `-`.** Encrypt from stdin and decrypt to stdout
  using the standard Unix `-` convention. `echo "Hello" | cfo -e -o out.cfo`
  encrypts piped input; `cfo -d file.cfo -o -` decrypts to stdout. When stdin
  is not a terminal, `-e` can be omitted entirely: `echo "Hello" | cfo -o out.cfo`
  auto-detects stdin. Decrypt from stdin is intentionally unsupported (the
  decryptor requires a seekable input for trailer-HMAC verification).

### Changed

- Filename listings (tar `-v` style) now go to stderr instead of stdout,
  keeping data output (`-o -`) clean for piping.

## v3.2.0 (2026-06-26)

### Changed

- **Argon2id parameters reduced** from 1 GiB / 4 passes to 256 MiB / 5 passes.
  For auto-generated 44-character passwords (~258 bits entropy), the KDF parameters
  are cryptographically irrelevant — the keyspace is physically unsearchable. For
  user-supplied passwords, 256 MiB is the threshold that forces even a custom-ASIC
  attacker into external DRAM (rather than on-die SRAM), which is where Argon2id's
  memory-hardness imposes real economic cost. Above 256 MiB, returns diminish:
  1 GiB quadruples both attacker per-core memory cost and user wait time. The time
  parameter was raised from 4 to 5 to partially compensate at negligible runtime
  cost. Derivation completes in ~1 second on modern hardware (down from ~4–8 s)
  while keeping brute-force cost above $200K in ASIC silicon even for a weak
  8-character password.
- **Console output redesigned to mimic tar(1).** No ANSI colors, no progress bars,
  no decorative symbols (✓, ✗, ⚠). Filenames are printed as each file is processed
  (like `tar -v`). Prompts, warnings, and errors go to stderr with a `cfo:` prefix;
  only data output (auto-generated password, filenames) goes to stdout. Success is
  silent. Help and version output use minimal plain-text formatting.

### Fixed

- **Source archive no longer stalls.** `build-all.sh` now uses `git archive` instead
  of `tar --exclude` for the source tarball, avoiding the 9.4 GiB untracked
  `bin.bin` test artifact that caused the tar step to hang.

## v3.1.0 (2026-06-25)

### Security

- `MaxArgon2Time` reduced from 100 to 10 passes to limit DoS potential from
  crafted files with inflated KDF parameters. Key derivation happens before
  HMAC verification, so safety limits are the only defense against parameter
  inflation attacks. No legitimate use case needs >10 passes with 1 GiB memory.
- Short-password warning: when encrypting multiple files with a user-supplied
  password shorter than 20 characters, a warning explains the v3 batch
  optimisation trade-off (one Argon2id run covers all files).

### Added

- `-a` / `--atomic` flag: decrypts to a temporary file in the output
  directory and renames to the final path only on success. Prevents partial
  plaintext from ever appearing at the target path if decryption fails
  mid-stream (e.g., a corrupted segment after the trailer HMAC has passed).

### Changed

- `FILEFORMAT.MD` rewritten for v3. The document now describes the current
  two-tier key derivation (master key + HKDF), the v3 trailer HMAC context,
  and the version-enforcement behaviour. v1/v2 formats are documented in a
  legacy section at the end.
- `README.MD` format version updated to v3; HMAC context updated to
  `cipherforge-trailer-hmac-v3`; new flags (`-q`, `-f`, `-a`) documented.

### Fixed

- `--atomic` mode: eliminated a redundant file descriptor (`os.CreateTemp` +
  `os.OpenFile` opened the temp file twice). The temp file is now used
  directly as the output writer.
- `build-all.sh`: enabled global `set -euo pipefail`; replaced `echo | cut`
  subshells with bash parameter expansion for OS/ARCH extraction.
- `test/test.sh`: added prerequisite checks (`timeout`, `dd`, `sha256sum`)
  with clear failure messages; added content-integrity verification (SHA-256)
  to single-file encrypt/decrypt tests; corrected `fault_kill_once` and
  `test_fault_truncate` to compare decrypted output against the saved original
  rather than stdout or a never-written file.
- `build-all.sh`: replaced `cd -` anti-patterns with explicit directory
  save/restore for robustness.
- `test/test.sh`: `pkill(1)` replaced with `kill` for portability; cleanup
  reliability improved.

## v3.0.1 (2026-06-20)

### Security

- Intermediate key material (`raw` slice) in `DeriveKeysFromMaster` and
  `DeriveKeys` is now copied into independent allocations and explicitly
  zeroed, preventing residual key data from lingering on the heap.
- Argon2id parameters read from file headers are now validated against
  upper-bound safety limits (`time ≤ 100`, `memory ≤ 16 GiB`) to prevent
  resource-exhaustion denial-of-service from crafted `.cfo` files.

### Added

- Package-level documentation on `internal/crypto` documenting the inherent
  Go garbage-collector limitation: heap compaction may retain copies of key
  material in freed memory beyond application control.

### Fixed

- Missing `format` import in `cmd/cfo/main.go` (pre-existing build error).
- Missing `masterKey` argument in `cmd/cfo/main_test.go` (pre-existing test
  compilation error).

## v3.0.0 (2026-06-18) — BREAKING CHANGE

### ⚠️ Breaking Changes

**v3 files are not compatible with v2 or earlier.** This is a mandatory upgrade for new files; use v2.1.0 to decrypt v1/v2 files.

### Changed

- **File format v3**: Optimized key derivation using master key + HKDF
  - Master key derived once from password using Argon2id
  - File-specific keys derived per-file using HKDF with file salt
  - No backward compatibility with v1/v2 files
  - v3 decoder rejects v1/v2 files with clear error message
- **Version field enforcement**: v3 requires Argon2id parameters in header (non-negotiable)
- **Trailer HMAC context**: New "cipherforge-trailer-hmac-v3" prevents downgrade attacks

### Why This Change

- **Performance**: Batch encryption of N files now requires 1 expensive Argon2id + N fast HKDFs instead of N expensive Argon2ids
  - Example: encrypting 10 files is ~10× faster for KDF (1 slow + 10 fast vs. 10 slow)
- **Security unchanged**: Password strength remains the only bottleneck; each file still gets unique key
- **Future-proof**: Separating master key derivation from file-specific key derivation enables future parallelization and key rotation strategies
- **Clean break**: Rather than support v2 forever, v3 is a deliberate, documented breaking change with clear upgrade path

### Migration

- **New files**: Use v3.0.0 (faster batch encryption, all new features)
- **Existing v1/v2 files**: Continue using v2.1.0 to decrypt; re-encrypt with v3.0.0 if desired
- **No in-place upgrade**: Files must be re-encrypted with v3.0.0 binary (v2.1.0 cannot read v3 files, v3.0.0 cannot read v1/v2 files)

## v2.1.0 (2026-06-07)

### Added

- `-q` / `--quiet` flag to suppress progress bar and summary output
- `-f` / `--force` flag to overwrite existing output files (safe by default)
- Encryption summary line showing input → output and file size
- File size displayed in progress bar prefix
- Short-password warning for `-p` passwords under 12 characters

### Changed

- `.cfo` files are now skipped when encrypting with wildcard patterns
- Password display unified with consistent box formatting
- Progress bar prefix widened from 40 to 50 characters

### Fixed

- Progress bar estimate now uses correct v2 header size (64 bytes)
- `macKey` zeroed immediately after last use instead of at function exit
- KDF parameter validation rejects `time=0`, `memory=0`, or `threads=0`
- Clean error message for files smaller than 40 bytes
- Glob errors properly propagated instead of silently ignored

## v2.0.1 (2026-06-06)

### Changed

- **File format v2**: Argon2id parameters (time, memory, threads) are now stored
  in the file header (12 bytes). Each encrypted file is self-describing — future
  parameter changes won't break decryption of existing archives.
- v2 decoders read v1 files transparently, falling back to production defaults.
- KDF parameters are authenticated by the trailer HMAC (v2 context string),
  preventing downgrade attacks.
- Header size increased from 52 to 64 bytes. Minimum file size from 92 to 104 bytes.

### Removed

- Package-level Argon2id globals removed. `DeriveKeys` now accepts a `format.Argon2Params`
  struct, making it a pure function.

## v1.0.1 (2026-06-05)

### Added

- `-h` / `--help` flag for inline help
- `-v` / `--version` flag for version information
- `-o <file>` flag for custom output filenames (single file only)
- `--platforms` flag on build script for selective cross-compilation
- SHA256 checksums generated for all release binaries
- MIT LICENSE file

### Changed

- Password format: 44-character flat string from a 58-character mixed-case clean pool (~258 bits entropy), replacing the 65-character hyphenated format from a 32-character pool
- Build script unified into a single `build-all.sh` with platform selection (`build-linux.sh` removed)

### Fixed

- Decrypt progress bar now computes an accurate plaintext size estimate from the trailer segment count, reaching 100% instead of capping at ~79%
- Potential panic on empty `-p` command-line argument
- Dead error return removed from `computeTrailerHMAC`
- Stale build command in integration test fallback (`cipherforge.go` → `../cmd/cfo/`)
- `go.mod` indirect dependency markings corrected (`go mod tidy`)
- README typo and stale Go version requirement (1.21 → 1.25)
- README updated with `-o`, `-h`, `-v` usage documentation

## v1.0.0 (2026-06-05)

First stable release.
