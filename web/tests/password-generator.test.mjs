import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';
import { enableFastAgeEncryption } from './age-node.mjs';

const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const wordlist = readFileSync(resolve('web/third-party/bip39/english.txt'), 'utf8').trim().split(/\r?\n/);
const wordSet = new Set(wordlist);
const cases = {
  base32: { bits: 256, valid: (v) => /^(?:[A-Z2-7]{4}-){12}[A-Z2-7]{4}$/.test(v) },
  hex: { bits: 256, valid: (v) => /^[0-9a-f]{64}$/.test(v) },
  base64url: { bits: 256, valid: (v) => /^[A-Za-z0-9_-]{43}$/.test(v) },
  words: { bits: 264, valid: (v) => { const words = v.split(' '); return words.length === 24 && words.every((w) => wordSet.has(w)); } },
};
function validCipherforgeBip39Phrase(value) {
  const words = value.split(' ');
  if (words.length !== 24 || words.some((w) => !wordSet.has(w))) return false;
  let acc = 0, nbits = 0;
  const bytes = [];
  for (const word of words) {
    acc = (acc << 11) | wordlist.indexOf(word);
    nbits += 11;
    while (nbits >= 8) { nbits -= 8; bytes.push((acc >>> nbits) & 0xff); acc &= (1 << nbits) - 1; }
  }
  if (bytes.length !== 33 || nbits !== 0) return false;
  const checksum = bytes[32];
  return createHash('sha256').update(Buffer.from(bytes.slice(0, 32))).digest()[0] === checksum;
}
let checks = 0;
function ok(name, cond, detail) {
  console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : ''));
  if (!cond) throw new Error('Check failed: ' + name + (detail ? ' — ' + detail : ''));
  checks++;
}
const page = await openPage(pageUrl, { width: 1280, height: 1100 });
await enableFastAgeEncryption(page);

async function readGeneratorState() {
  return await page.evaluate(`({
    value: document.getElementById('cf-secret-input').value,
    hint: document.getElementById('cf-secret-hint').textContent,
    tone: document.getElementById('cf-secret-hint').dataset.tone,
    length: document.getElementById('cf-secret-len').textContent,
    copyDisabled: document.getElementById('cf-copy-key-btn').disabled,
    toast: document.getElementById('toast').textContent,
    formatValue: document.getElementById('cf-gen-format').value,
    formatHidden: document.getElementById('cf-gen-format-wrap').hidden,
    description: document.getElementById('cf-key-desc').textContent,
    visibleType: document.getElementById('cf-secret-input').type,
  })`);
}
async function chooseFormat(format) {
  await page.evaluate(`(() => {
    const select = document.getElementById('cf-gen-format');
    select.value = ${JSON.stringify(format)};
    select.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  })()`);
  await sleep(20);
}
async function generate() {
  const before = await page.evaluate("document.getElementById('cf-secret-input').value");
  await page.evaluate("document.getElementById('cf-gen-key-btn').click(); true");
  for (let i = 0; i < 150; i++) {
    await sleep(30);
    const state = await readGeneratorState();
    if (state.value !== before && !state.hint.startsWith('Checking 24-word phrase')) return state;
  }
  throw new Error('Generated value did not appear');
}
async function setInput(value) {
  await page.evaluate(`(() => {
    const el = document.getElementById('cf-secret-input');
    el.value = ${JSON.stringify(value)};
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
  await sleep(20);
  return await readGeneratorState();
}
async function pgpRoundTrip(text) {
  await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
  await sleep(40);
  await page.evaluate(`(() => { const el = document.getElementById('cf-enc-plaintext-input'); el.value = ${JSON.stringify(text)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-encrypt-btn').disabled && (document.getElementById('cf-enc-status').textContent.startsWith('Encrypted') || !document.getElementById('cf-enc-error-box').hidden)", 60000);
  const encErr = await page.evaluate("document.getElementById('cf-enc-error-box').hidden ? '' : document.getElementById('cf-enc-error-box').textContent");
  ok('OpenPGP roundtrip encrypts with ' + text, encErr === '', encErr);
  await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
  await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN PGP MESSAGE-----')", 10000);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-decrypt-btn').disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified') || !document.getElementById('cf-error-box').hidden)", 60000);
  const result = await page.evaluate("({status:document.getElementById('cf-overall-status').textContent, error:document.getElementById('cf-error-box').hidden ? '' : document.getElementById('cf-error-box').textContent, preview:document.getElementById('cf-plaintext-out').textContent, hint:document.getElementById('cf-secret-hint').textContent})");
  ok('OpenPGP passphrase roundtrip decrypts', result.error === '' && result.status.startsWith('Verified') && result.preview === text, result.status + ' ' + result.error);
  ok('OpenPGP roundtrip preserves generated entropy hint', result.hint.includes('CSPRNG entropy'), result.hint);
}
async function cipherforgeRoundTrip(text) {
  await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
  await sleep(40);
  await page.evaluate(`(() => { const el = document.getElementById('cf-enc-plaintext-input'); el.value = ${JSON.stringify(text)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-encrypt-btn').disabled && (document.getElementById('cf-enc-status').textContent.startsWith('Encrypted') || !document.getElementById('cf-enc-error-box').hidden)", 60000);
  const encErr = await page.evaluate("document.getElementById('cf-enc-error-box').hidden ? '' : document.getElementById('cf-enc-error-box').textContent");
  ok('Cipherforge roundtrip encrypts with ' + text, encErr === '', encErr);
  await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
  await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN CIPHERFORGE MESSAGE-----')", 10000);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-decrypt-btn').disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified') || !document.getElementById('cf-error-box').hidden)", 60000);
  const result = await page.evaluate("({status:document.getElementById('cf-overall-status').textContent, error:document.getElementById('cf-error-box').hidden ? '' : document.getElementById('cf-error-box').textContent, preview:document.getElementById('cf-plaintext-out').textContent, hint:document.getElementById('cf-secret-hint').textContent})");
  ok('Cipherforge key roundtrip decrypts', result.error === '' && result.status.startsWith('Verified') && result.preview === text, result.status + ' ' + result.error);
  ok('Cipherforge roundtrip preserves generated entropy hint', result.hint.includes('CSPRNG entropy'), result.hint);
}

try {
  // Cipherforge's key is a fixed 32-byte key, available in four encodings.
  ok('Cipherforge shows the generator format selector', (await readGeneratorState()).formatHidden === false);
  const cfOptions = await page.evaluate("[...document.querySelectorAll('#cf-gen-format option')].map(o => ({ value: o.value, text: o.textContent }))");
  ok('Cipherforge offers four key formats', JSON.stringify(cfOptions.map((o) => o.value)) === JSON.stringify(['base32', 'hex', 'base64url', 'words']), JSON.stringify(cfOptions));
  for (const option of cfOptions) ok('Cipherforge format ' + option.value + ' states 256-bit', option.text.includes('256') && option.text.includes('bit'), option.text);
  const initialKey = await generate();
  ok('Cipherforge generator still produces 256-bit Base32 key', /^(?:[A-Z2-7]{4}-){12}[A-Z2-7]{4}$/.test(initialKey.value), initialKey.value);
  ok('Cipherforge key hint reports 256-bit generated entropy', initialKey.tone === 'ok' && initialKey.hint.includes('Generated Base32 groups key') && initialKey.hint.includes('256 bits') && initialKey.hint.includes('CSPRNG entropy'), initialKey.hint);

  for (const format of Object.keys(cases)) {
    await chooseFormat(format);
    const generated = await generate();
    const valid = format === 'words' ? validCipherforgeBip39Phrase(generated.value) : cases[format].valid(generated.value);
    ok('Cipherforge ' + format + ': generated value has the right valid shape', valid, generated.value);
    ok('Cipherforge ' + format + ': hint reports 256-bit generated entropy', generated.tone === 'ok' && generated.hint.includes('Generated') && generated.hint.includes('256 bits') && generated.hint.includes('CSPRNG entropy'), generated.hint);
    ok('Cipherforge ' + format + ': toast reports 256 bits', generated.toast.includes('256 bits'), generated.toast);
    await cipherforgeRoundTrip('cipherforge format roundtrip ' + format);
    const edited = await setInput(generated.value + 'x');
    ok('Cipherforge ' + format + ': editing removes generated-entropy claim', !edited.hint.includes('Generated') && !edited.hint.includes('CSPRNG') && edited.tone === 'error', edited.hint);
  }

  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(100);
  const initial = await readGeneratorState();
  ok('OpenPGP shows passphrase format selector', initial.formatHidden === false);
  ok('OpenPGP key description states generated entropy minimum', initial.description.includes('at least 256 bits'), initial.description);
  const options = await page.evaluate("[...document.querySelectorAll('#cf-gen-format option')].map(o => ({ value: o.value, text: o.textContent }))");
  ok('four passphrase formats offered', JSON.stringify(options.map((o) => o.value)) === JSON.stringify(['base32', 'hex', 'base64url', 'words']), JSON.stringify(options));
  for (const option of options) {
    const expected = option.value === 'words' ? '264' : '256';
    ok('format option ' + option.value + ' states its bit strength', option.text.includes(expected) && option.text.includes('bit'), option.text);
  }

  for (const format of Object.keys(cases)) {
    const c = cases[format];
    await chooseFormat(format);
    const first = await generate();
    ok(format + ': generator selects requested format', first.formatValue === format);
    ok(format + ': generated value has the right shape', c.valid(first.value), first.value);
    ok(format + ': hint reports ' + c.bits + ' bits of CSPRNG entropy', first.tone === 'ok' && first.hint.includes('Generated') && first.hint.includes(String(c.bits) + ' bits') && first.hint.includes('CSPRNG entropy'), first.hint);
    ok(format + ': length label shows characters and UTF-8 bytes', first.length.includes(' characters') && first.length.includes(' UTF-8 bytes'), first.length);
    ok(format + ': copy enabled and toast reports bit strength', first.copyDisabled === false && first.toast.includes(String(c.bits) + ' bits'), first.toast);
    const second = await generate();
    ok(format + ': two generations differ', second.value !== first.value);
    ok(format + ': second generation has the right shape', c.valid(second.value), second.value);
    const edited = await setInput(second.value + 'x');
    ok(format + ': editing removes generated-entropy claim', !edited.hint.includes('Generated') && !edited.hint.includes('CSPRNG') && edited.tone === 'ok', edited.hint);
    ok(format + ': editing keeps copy available', edited.copyDisabled === false);

    // Exercise an actual OpenPGP encrypt/decrypt with this passphrase format.
    await chooseFormat(format);
    const roundtrip = await generate();
    await pgpRoundTrip('passphrase format roundtrip ' + format);
  }

  // A 24-word phrase contains spaces and must be used verbatim by both engines.
  await page.evaluate("document.getElementById('cf-format-age').click(); true");
  await sleep(100);
  await chooseFormat('words');
  const words = await generate();
  ok('age retains the generated word phrase across format switch', cases.words.valid(words.value) && words.hint.includes('264 bits') && words.formatHidden === false, words.hint);
  ok('age description states generated entropy minimum', words.description.includes('at least 256 bits'));
  await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
  await sleep(40);
  await page.evaluate(`(() => { const el = document.getElementById('cf-enc-plaintext-input'); el.value = 'age word phrase roundtrip'; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-encrypt-btn').disabled && (document.getElementById('cf-enc-status').textContent.startsWith('Encrypted') || !document.getElementById('cf-enc-error-box').hidden)", 60000);
  ok('age encrypts with generated 24-word phrase', await page.evaluate("document.getElementById('cf-enc-error-box').hidden"));
  await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
  await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN AGE ENCRYPTED FILE-----')", 10000);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-decrypt-btn').disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified') || !document.getElementById('cf-error-box').hidden)", 60000);
  const ageResult = await page.evaluate("({status:document.getElementById('cf-overall-status').textContent, error:document.getElementById('cf-error-box').hidden ? '' : document.getElementById('cf-error-box').textContent, preview:document.getElementById('cf-plaintext-out').textContent, hint:document.getElementById('cf-secret-hint').textContent})");
  ok('age roundtrip decrypts with the 24-word phrase including spaces', ageResult.error === '' && ageResult.status.startsWith('Verified') && ageResult.preview === 'age word phrase roundtrip', ageResult.status + ' ' + ageResult.error);
  ok('age roundtrip preserves generated entropy hint', ageResult.hint.includes('264 bits') && ageResult.hint.includes('CSPRNG entropy'), ageResult.hint);

  // The age visibility noun was corrected while adding the generator formats.
  await page.evaluate("document.getElementById('cf-toggle-key-vis-btn').click(); true");
  const shown = await readGeneratorState();
  const toggleShow = await page.evaluate("({text:document.getElementById('cf-toggle-key-vis-btn').textContent, pressed:document.getElementById('cf-toggle-key-vis-btn').getAttribute('aria-pressed')})");
  ok('age Show/Hide uses passphrase noun', shown.visibleType === 'text' && toggleShow.text === 'Hide passphrase' && toggleShow.pressed === 'true', JSON.stringify(toggleShow));
  await page.evaluate("document.getElementById('cf-toggle-key-vis-btn').click(); true");
  const hidden = await readGeneratorState();
  ok('age passphrase can be hidden again', hidden.visibleType === 'password' && await page.evaluate("document.getElementById('cf-toggle-key-vis-btn').textContent === 'Show passphrase'"));

  console.log('TOTAL generator checks passed:', checks);
} finally {
  await page.close();
}
