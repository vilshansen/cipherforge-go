# age-encryption — vendored notice

- Project: typage / `age-encryption` (an implementation of the age format by
  Filippo Valsorda and contributors)
- Version: 0.4.0 (npm package `age-encryption@0.4.0`)
- Upstream source: <https://github.com/FiloSottile/typage>
- License: BSD-3-Clause (see [LICENSE](LICENSE) in this directory).
- npm tarball: `https://registry.npmjs.org/age-encryption/-/age-encryption-0.4.0.tgz`

The package is bundled inline in `web/cipherforge_web.html` for offline,
passphrase-based (symmetric) age support. Only the `Encrypter`, `Decrypter`,
and `armor` exports are used; no recipient or identity types are exposed by the
web app. The browser bundle was produced with esbuild 0.27.2 from this entry
point:

```js
export { Encrypter, Decrypter, armor } from 'age-encryption';
```

with `--bundle --minify --format=iife --global-name=age --platform=browser
--target=es2022` (plus the inline license notice in the HTML build).

The bundle includes code from these MIT-licensed dependencies; their license
texts are copied under [dependencies](dependencies/):

- `@noble/ciphers` 2.5.0
- `@noble/curves` 2.5.1
- `@noble/hashes` 2.5.1
- `@noble/post-quantum` 0.8.0
- `@scure/base` 2.5.1

SHA-256 (Base64) of the embedded age script text:

`O6BdaM16LYr+Cw6CIOqrMcplxVzoYUy5tadI/Zh2F5I=`

To update the vendored library, rebuild the bundle with esbuild, replace the
age `<script>` block in the HTML, update this notice and the license files,
and recompute the `script-src` SHA-256 hashes in the page's
Content-Security-Policy meta tag.
