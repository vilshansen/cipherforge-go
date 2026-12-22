# OpenPGP.js — vendored notice

- Project: OpenPGP.js
- Version: 6.3.3 (npm package `openpgp@6.3.3`)
- Upstream source: <https://github.com/openpgpjs/openpgpjs>
- Files used: `dist/openpgp.min.js` and `LICENSE` from the npm tarball
  (`https://registry.npmjs.org/openpgp/-/openpgp-6.3.3.tgz`).
- License: GNU Lesser General Public License v3.0 or later
  (see [LICENSE](LICENSE) in this directory).

The browser build is embedded inline in `web/cipherforge_web.html` for
offline, password-based (symmetric) OpenPGP support using AES-256. The only
change to the distributed minified file is removal of its trailing
`//# sourceMappingURL=openpgp.min.js.map` comment. Its copyright/license header
is retained.

SHA-256 (Base64) of the embedded OpenPGP.js script text:

`fqEe4eQWzj0+kMGdU/Q02B0jAqcdMyTeo/rGhrG4p04=`

To update the vendored library, replace the contents of the first inline
`<script>` block in the HTML with the new `dist/openpgp.min.js` (without the
source-map comment), update this notice and `LICENSE`, and recompute the
`script-src` SHA-256 hash in the page's Content-Security-Policy meta tag.
