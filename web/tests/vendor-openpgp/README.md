# Test-only vendor dependency

`openpgp.min.mjs` is the unmodified ESM browser bundle from the npm package
`openpgp@6.3.3` (`dist/openpgp.min.mjs`). It is used by the Node-side test
harness to inspect OpenPGP packets/session-key algorithms produced by the page
and to generate test fixtures. The app itself uses the separately embedded
`dist/openpgp.min.js` build; see `web/third-party/openpgp/NOTICE.md` and
`web/third-party/openpgp/LICENSE`. Upstream: <https://github.com/openpgpjs/openpgpjs>.
