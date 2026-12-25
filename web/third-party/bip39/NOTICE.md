# BIP39 English wordlist — vendored notice

- Source: [bitcoin/bips — bip-0039/english.txt](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt)
- Spec: [BIP-39: Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- License: MIT (the BIP states: "This BIP falls under the MIT License"). See
  [LICENSE](LICENSE).
- Length: 2048 words.
- SHA-256 of the source file (`english.txt`):
  `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`

The wordlist is embedded inline in `web/cipherforge_web.html` and used by the
browser's **24-word phrase** auto-generated passphrase format. Each of the 24
words is drawn independently and uniformly from this 2048-word list using
cryptographically secure random values, giving 24 × 11 = **264 bits** of
entropy. The generated phrase is a passphrase made from the BIP39 English
wordlist; the page does not derive a BIP32 wallet seed from it.

`web/verify.mjs` checks that the wordlist embedded in the page matches the
tracked `english.txt` file exactly.
