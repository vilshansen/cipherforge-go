#!/usr/bin/env node
// Dependency-free integrity check for the self-contained Cipherforge Multi-Format Encryptor page.
// Run: node web/verify.mjs
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, 'cipherforge_web.html'), 'utf8');
const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('base64');
const fail = (message) => { console.error('FAIL: ' + message); process.exit(1); };

const styles = [...html.matchAll(/<style>([\s\S]*?)<\/style>/g)].map((m) => m[1]);
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
if (styles.length !== 1) fail(`expected exactly one inline style block, found ${styles.length}`);
if (scripts.length !== 3) fail(`expected exactly three inline script blocks, found ${scripts.length}`);
if ((html.match(/<script\b/gi) || []).length !== scripts.length) fail('a <script> tag with attributes (for example src=) was found; all JavaScript must be inline');
if ((html.match(/<style\b/gi) || []).length !== styles.length) fail('a <style> tag with attributes was found');
if (/@import\b/i.test(styles[0]) || /url\(\s*['"]?(?:https?:)?\/\//i.test(styles[0])) fail('the inline stylesheet references an external resource');

const meta = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)" \/>/);
if (!meta) fail('Content-Security-Policy meta tag not found');
const csp = meta[1];
const directive = (name) => {
  const found = csp.split(';').map((p) => p.trim()).find((p) => p.split(/\s+/)[0] === name);
  return found ? found.split(/\s+/).slice(1) : [];
};
const pinnedHashes = (name) => directive(name)
  .filter((token) => /^'sha256-[A-Za-z0-9+/=]+'$/.test(token))
  .map((token) => token.slice(8, -1));

const styleHashes = pinnedHashes('style-src');
const scriptHashes = pinnedHashes('script-src');
const wantStyle = sha256(styles[0]);
const wantScripts = scripts.map(sha256);
if (styleHashes.length !== 1 || styleHashes[0] !== wantStyle) fail('style-src SHA-256 does not match the inline style block');
if (scriptHashes.length !== scripts.length || wantScripts.some((hash) => !scriptHashes.includes(hash))) {
  fail('script-src SHA-256 values do not match the inline script blocks (recompute pinning)');
}
if (!csp.includes("default-src 'none'") || !csp.includes("connect-src 'none'") || !csp.includes("form-action 'none'") || !csp.includes("base-uri 'none'") || !csp.includes("require-trusted-types-for 'script'")) {
  fail('expected restrictive CSP directives are missing');
}

// Outside the three pinned script/style blocks, no external subresources,
// inline event handlers, or style attributes may exist.
const markup = html.replace(/<style>[\s\S]*?<\/style>/g, '').replace(/<script>[\s\S]*?<\/script>/g, '');
if (/<script\b[^>]*\bsrc\s*=/i.test(markup)) fail('external script element found');
const links = [...markup.matchAll(/<link\b[^>]*>/gi)].map((m) => m[0]);
if (links.some((tag) => !/\brel="icon"/i.test(tag) || !/\bhref="data:/i.test(tag))) fail('a <link> other than the inline data: icon was found');
if (/\sstyle\s*=/i.test(markup)) fail('inline style attribute found (blocked by hash CSP)');
if (/\son[a-z]+\s*=/i.test(markup)) fail('inline event handler attribute found');
if (/<(?:link|img|iframe|object|embed)\b[^>]*\b(?:src|href)\s*=\s*["']https?:/i.test(markup)) fail('external subresource found');

const read = (relative) => readFileSync(join(here, relative), 'utf8');
const noticeHashes = (relative) => {
  const match = read(relative).match(/`([A-Za-z0-9+/]{43}=)`/);
  if (!match) fail('no SHA-256 hash found in ' + relative);
  return match[1];
};
const openPgpScript = scripts.find((s) => s.includes('OpenPGP.js v6.3.3'));
const ageScript = scripts.find((s) => s.includes('age-encryption v0.4.0'));
if (!openPgpScript || !ageScript) fail('expected vendor script markers were not found');
if (noticeHashes('third-party/openpgp/NOTICE.md') !== sha256(openPgpScript)) fail('OpenPGP.js notice hash is stale');
if (noticeHashes('third-party/age-encryption/NOTICE.md') !== sha256(ageScript)) fail('age-encryption notice hash is stale');

const wordlistBlock = scripts[2].match(/const BIP39_ENGLISH_WORDS = Object\.freeze\(\[([\s\S]*?)\]\);/);
if (!wordlistBlock) fail('BIP39 English wordlist was not found in the app script');
const embeddedWords = [...wordlistBlock[1].matchAll(/'([a-z]+)'/g)].map((m) => m[1]);
const wordlistText = read('third-party/bip39/english.txt');
const sourceWords = wordlistText.trim().split(/\r?\n/);
if (embeddedWords.length !== 2048 || sourceWords.length !== 2048 ||
    embeddedWords.some((word, i) => word !== sourceWords[i])) {
  fail('the inline BIP39 wordlist does not match third-party/bip39/english.txt');
}
const wordlistHash = createHash('sha256').update(wordlistText, 'utf8').digest('hex');
if (!read('third-party/bip39/NOTICE.md').includes(wordlistHash)) fail('BIP39 wordlist notice hash is stale');

console.log(`OK: CSP pins 1 style block and ${scripts.length} inline scripts; vendor notices and BIP39 wordlist match.`);
console.log('OpenPGP.js  sha256-' + sha256(openPgpScript));
console.log('age         sha256-' + sha256(ageScript));
console.log('app         sha256-' + sha256(scripts[2]));
console.log('style       sha256-' + wantStyle);
