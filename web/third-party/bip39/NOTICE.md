# BIP39 English wordlist — vendored notice

- Source: [bitcoin/bips — bip-0039/english.txt](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt)
- Spec: [BIP-39: Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- License: MIT (the BIP states: "This BIP falls under the MIT License"). See
  [LICENSE](LICENSE).
- Length: 2048 words.
- SHA-256 of the source file (`english.txt`):
  `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`

The wordlist is embedded inline in `web/cipherforge_web.html` and used by the
browser's **24-word phrase** auto-generated secret format:

- For **Cipherforge**, the page generates a valid 24-word BIP39 mnemonic from
  32 random bytes (256 bits of entropy plus an 8-bit SHA-256 checksum) and
  decodes it back to the same 32-byte key after validating the checksum.
- For **OpenPGP and age**, the passphrase is 24 independently sampled words
  from this 2048-word list, giving 24 × 11 = **264 bits** of entropy.

Neither use derives a BIP32 wallet seed from the phrase.

`web/verify.mjs` checks that the wordlist embedded in the page matches the
tracked `english.txt` file exactly.
