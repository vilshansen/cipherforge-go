import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { openPage } from './cdp.mjs';
import { PYTHON_PATH, AGE_PATH } from './tools.mjs';

const python = PYTHON_PATH;
const ptyHelper = fileURLToPath(new URL('./age-cli-pty.py', import.meta.url));
if (!AGE_PATH) throw new Error('age CLI not found. Set AGE_PATH.');
const fixtureDir = resolve('.build/web-prod/fixtures');
const ageDir = resolve('.build/web-prod/age-fixtures');
const testOut = resolve('.build/web-prod/age-test-out');
const dlDir = resolve('.build/web-prod/age-test-downloads');
const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const manifest = JSON.parse(readFileSync(join(ageDir, 'manifest.json'), 'utf8'));
const P = manifest.passphrase;
const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');

const results = [];
let currentGroup = '';
function group(name) { currentGroup = name; console.log('\n== ' + name + ' =='); }
function ok(name, cond, detail) {
  results.push({ group: currentGroup, name, pass: !!cond, detail });
  console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : ''));
  if (!cond) throw new Error('Check failed: ' + name + (detail ? ' — ' + detail : ''));
}
function eq(name, got, want) { ok(name, got === want, got === want ? '' : `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); }
let labelCounter = 0;
const nextLabel = (p) => p + '-' + (++labelCounter);
function clearDownloads() { rmSync(dlDir, { recursive: true, force: true }); mkdirSync(dlDir, { recursive: true }); }

function agePty(mode, passphrase, args, label) {
  const r = spawnSync(python, [ptyHelper, mode, passphrase, ...args], { encoding: 'utf8', timeout: 180000, env: { ...process.env, AGE_PATH } });
  if (r.status !== 0) throw new Error(`age CLI ${label} failed (${r.status}): ${r.stdout} ${r.stderr}`);
  return r.stdout;
}
function ageCliDecrypt(cipherPath, passphrase, label) {
  const outDir = join(testOut, label);
  mkdirSync(outDir, { recursive: true });
  const out = join(outDir, 'plain.bin');
  rmSync(out, { force: true });
  agePty('decrypt', passphrase, ['-o', out, cipherPath], label);
  return readFileSync(out);
}

async function downloadByButton(page, buttonId) {
  clearDownloads();
  await page.evaluate(`document.getElementById(${JSON.stringify(buttonId)}).click(); true`);
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    const files = readdirSync(dlDir);
    const pending = files.some((f) => f.endsWith('.crdownload'));
    const complete = files.filter((f) => !f.endsWith('.crdownload'));
    if (!pending && complete.length > 0) {
      const name = complete[0];
      const size = statSync(join(dlDir, name)).size;
      await sleep(80);
      if (statSync(join(dlDir, name)).size === size) return { name, bytes: readFileSync(join(dlDir, name)) };
    }
    await sleep(50);
  }
  throw new Error('Download did not finish for ' + buttonId + ': ' + JSON.stringify(readdirSync(dlDir)));
}

async function reload(page) {
  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint') && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(120);
}
async function switchFormat(page, format) {
  await page.evaluate(`document.getElementById('cf-format-${format}').click(); true`);
  await page.waitFor(`document.getElementById('cf-format-${format}').getAttribute('aria-pressed') === 'true'`);
  await sleep(80);
}
async function switchMode(page, mode) {
  await page.evaluate(`document.getElementById('cf-mode-${mode}').click(); true`);
  await page.waitFor(`document.getElementById('cf-mode-${mode}').getAttribute('aria-pressed') === 'true'`);
  await sleep(60);
}
async function openAgePage(page, mode = 'decrypt') {
  await reload(page);
  await switchFormat(page, 'age');
  await switchMode(page, mode);
}
async function setPass(page, value) {
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
}
async function setTextarea(page, id, text) {
  await page.evaluate(`(() => { const el = document.getElementById(${JSON.stringify(id)}); el.value = ${JSON.stringify(text)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
}
async function decryptResult(page) {
  return await page.evaluate(`(() => {
    const badge = {};
    for (const li of document.querySelectorAll('#age-checklist li')) {
      const b = li.querySelector('.cf-badge');
      badge[li.dataset.step] = { status: b.dataset.status, label: b.textContent };
    }
    return {
      status: document.getElementById('cf-overall-status').textContent,
      statusTone: document.getElementById('cf-overall-status').dataset.tone,
      errorHidden: document.getElementById('cf-error-box').hidden,
      error: document.getElementById('cf-error-box').textContent,
      badges: badge,
      preview: document.getElementById('cf-plaintext-out').textContent,
      previewPlaceholder: document.getElementById('cf-plaintext-out').dataset.placeholder,
      note: document.getElementById('cf-preview-note').textContent,
      downloadDisabled: document.getElementById('cf-download-btn').disabled,
      copyDisabled: document.getElementById('cf-copy-plain-btn').disabled,
      meta: {
        armor: document.getElementById('age-meta-armor').textContent,
        version: document.getElementById('age-meta-version').textContent,
        recipient: document.getElementById('age-meta-recipient').textContent,
        work: document.getElementById('age-meta-work').textContent,
        cipher: document.getElementById('age-meta-cipher').textContent,
        salt: document.getElementById('age-meta-salt').textContent,
        filesize: document.getElementById('age-meta-filesize').textContent,
        ptsize: document.getElementById('age-meta-ptsize').textContent,
      },
      progressHidden: document.getElementById('cf-decrypt-progress').hidden,
    };
  })()`);
}
async function encryptResult(page) {
  return await page.evaluate(`(() => ({
    status: document.getElementById('cf-enc-status').textContent,
    statusTone: document.getElementById('cf-enc-status').dataset.tone,
    errorHidden: document.getElementById('cf-enc-error-box').hidden,
    error: document.getElementById('cf-enc-error-box').textContent,
    meta: document.getElementById('cf-enc-meta').textContent,
    armorText: document.getElementById('cf-enc-armor-out').textContent,
    armorPlaceholder: document.getElementById('cf-enc-armor-out').dataset.placeholder,
    copyDisabled: document.getElementById('cf-copy-armor-btn').disabled,
    dlArmorDisabled: document.getElementById('cf-enc-dl-armor-btn').disabled,
    dlBinDisabled: document.getElementById('cf-enc-dl-bin-btn').disabled,
    sendDisabled: document.getElementById('cf-enc-send-to-dec-btn').disabled,
    progressHidden: document.getElementById('cf-encrypt-progress').hidden,
  }))()`);
}
async function clickDecryptAndWait(page, timeout = 180000) {
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor(`(() => {
    const btn = document.getElementById('cf-decrypt-btn');
    const err = document.getElementById('cf-error-box');
    const s = document.getElementById('cf-overall-status').textContent;
    return !btn.disabled && (!err.hidden || s.startsWith('Verified'));
  })()`, timeout);
  await sleep(35);
  return await decryptResult(page);
}
async function clickEncryptAndWait(page, timeout = 180000) {
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor(`(() => {
    const btn = document.getElementById('cf-encrypt-btn');
    const err = document.getElementById('cf-enc-error-box');
    const s = document.getElementById('cf-enc-status').textContent;
    return !btn.disabled && (!err.hidden || s.startsWith('Encrypted'));
  })()`, timeout);
  await sleep(35);
  return await encryptResult(page);
}
async function loadDecryptFile(page, path) {
  const name = path.split(/[\\/]/).pop();
  if (/\.asc$/i.test(path)) {
    const len = readFileSync(path, 'utf8').length;
    await page.setFileInput('#cf-file-input', [path]);
    await page.waitFor(`(() => { const ta = document.getElementById('cf-armor-input'); return !ta.hidden && ta.value.length === ${len}; })()`, 30000);
  } else {
    await page.setFileInput('#cf-file-input', [path]);
    await page.waitFor(`(() => { const b = document.getElementById('cf-loaded-file-banner'); const e = document.getElementById('cf-error-box'); return !e.hidden || (!b.hidden && document.getElementById('cf-loaded-file-info').textContent.includes(${JSON.stringify(name)})); })()`, 30000);
  }
}
function binarySizeOf(path) {
  const raw = readFileSync(path);
  if (!/\.asc$/i.test(path)) return raw.length;
  const lines = raw.toString('utf8').trim().split(/\r\n|\n|\r/).map((l) => l.trim());
  const b64 = lines.filter((l) => !l.startsWith('-----')).join('');
  return Buffer.from(b64, 'base64').length;
}
function rawAgeBytes(path) {
  const raw = readFileSync(path);
  if (!/\.asc$/i.test(path)) return raw;
  const lines = raw.toString('utf8').trim().split(/\r\n|\n|\r/).map((l) => l.trim());
  return Buffer.from(lines.filter((l) => !l.startsWith('-----')).join(''), 'base64');
}
function headerInfoOf(path) {
  const raw = rawAgeBytes(path).toString('latin1');
  const m = raw.match(/^age-encryption\.org\/v1\n-> scrypt ([A-Za-z0-9+/]+) ([1-9][0-9]*)\n/);
  if (!m) throw new Error('test helper could not parse scrypt header for ' + path);
  return { saltHex: Buffer.from(m[1], 'base64').toString('hex'), logN: Number(m[2]) };
}
function expectedDecryptedName(fileName) { return fileName.replace(/(?:\.(?:age|asc|cfo|pgp|gpg))+$/i, '') || (fileName + '.decrypted'); }

(async () => {
  rmSync(testOut, { recursive: true, force: true });
  mkdirSync(testOut, { recursive: true });
  clearDownloads();
  const page = await openPage(pageUrl, { downloadDir: dlDir, width: 1280, height: 1100 });
  try {
    group('age format switch and UI copy');
    const init = await page.evaluate(`({ageLib: typeof globalThis.age, scripts: document.querySelectorAll('script').length, formats: [...document.querySelectorAll('[aria-label="Encryption format"] button')].map(b => b.textContent), defaultFormat: document.getElementById('cf-format-cipherforge').getAttribute('aria-pressed')})`);
    eq('bundled age library loaded', init.ageLib, 'object');
    eq('three inline scripts (two vendors + app)', init.scripts, 3);
    eq('format button order', JSON.stringify(init.formats), JSON.stringify(['Cipherforge', 'OpenPGP', 'age']));
    eq('Cipherforge default format', init.defaultFormat, 'true');
    await switchFormat(page, 'age');
    const ui = await page.evaluate(`({
      pressed: document.getElementById('cf-format-age').getAttribute('aria-pressed'),
      cfPressed: document.getElementById('cf-format-cipherforge').getAttribute('aria-pressed'),
      pgpPressed: document.getElementById('cf-format-openpgp').getAttribute('aria-pressed'),
      brand: document.getElementById('cf-brand-meta').textContent,
      footer: document.getElementById('cf-footer-meta').textContent,
      keyTitle: document.getElementById('cf-key-title').textContent,
      keyDesc: document.getElementById('cf-key-desc').textContent,
      gen: document.getElementById('cf-gen-key-btn').textContent,
      vis: document.getElementById('cf-toggle-key-vis-btn').textContent,
      copy: document.getElementById('cf-copy-key-btn').textContent,
      payloadTitle: document.getElementById('cf-payload-title').textContent,
      payloadDesc: document.getElementById('cf-payload-desc').textContent,
      decrypt: document.getElementById('cf-decrypt-btn').textContent,
      encrypt: document.getElementById('cf-encrypt-btn').textContent,
      outputTitle: document.getElementById('cf-enc-output-title').textContent,
      dlArmor: document.getElementById('cf-enc-dl-armor-btn').textContent,
      dlBin: document.getElementById('cf-enc-dl-bin-btn').textContent,
      metadataTitle: document.getElementById('cf-metadata-title').textContent,
      ageChecklistHidden: document.getElementById('age-checklist').hidden,
      cfChecklistHidden: document.getElementById('cf-checklist').hidden,
      pgpChecklistHidden: document.getElementById('pgp-checklist').hidden,
      ageMetaHidden: document.getElementById('age-meta').hidden,
      cfMetaHidden: document.getElementById('cf-meta-cipherforge').hidden,
      pgpMetaHidden: document.getElementById('pgp-meta').hidden,
      hint: document.getElementById('cf-secret-hint').textContent,
      hintTone: document.getElementById('cf-secret-hint').dataset.tone,
      placeholder: document.getElementById('cf-armor-input').placeholder,
      visibleHasV9: /v9|v11/i.test(document.body.innerText),
    })`);
    eq('age format button pressed', ui.pressed, 'true');
    eq('Cipherforge format unpressed', ui.cfPressed, 'false');
    eq('OpenPGP format unpressed', ui.pgpPressed, 'false');
    ok('brand mentions age/scrypt/ChaCha20-Poly1305', ui.brand === 'age · scrypt · ChaCha20-Poly1305', ui.brand);
    ok('footer mentions age', ui.footer.includes('age') && ui.footer.includes('STREAM'), ui.footer);
    ok('key title says age passphrase', ui.keyTitle.includes('age passphrase'), ui.keyTitle);
    ok('key desc mentions scrypt and ChaCha20-Poly1305', ui.keyDesc.includes('scrypt') && ui.keyDesc.includes('ChaCha20-Poly1305'), ui.keyDesc);
    eq('generate button passphrase', ui.gen, 'Generate random passphrase');
    eq('visibility button passphrase', ui.vis, 'Show passphrase');
    eq('copy button passphrase', ui.copy, 'Copy passphrase');
    eq('payload title age', ui.payloadTitle, 'Encrypted age file');
    ok('payload desc mentions scrypt-only symmetric', ui.payloadDesc.includes('scrypt') && ui.payloadDesc.includes('symmetric'), ui.payloadDesc);
    eq('decrypt button age', ui.decrypt, 'Decrypt age file');
    eq('encrypt button age', ui.encrypt, 'Encrypt with age');
    eq('output title age', ui.outputTitle, 'ASCII-armored age output');
    eq('armor download label .age.asc', ui.dlArmor, 'Download .age.asc');
    eq('binary download label .age', ui.dlBin, 'Download .age');
    eq('metadata title age', ui.metadataTitle, 'Parsed age metadata');
    eq('age checklist visible', ui.ageChecklistHidden, false);
    eq('Cipherforge checklist hidden', ui.cfChecklistHidden, true);
    eq('OpenPGP checklist hidden', ui.pgpChecklistHidden, true);
    eq('age metadata visible', ui.ageMetaHidden, false);
    eq('Cipherforge metadata hidden', ui.cfMetaHidden, true);
    eq('OpenPGP metadata hidden', ui.pgpMetaHidden, true);
    ok('empty passphrase hint for age', ui.hintTone === 'muted' && ui.hint.includes('age passphrase'), ui.hint);
    ok('age armor placeholder', ui.placeholder.startsWith('-----BEGIN AGE ENCRYPTED FILE-----'), ui.placeholder);
    eq('age mode visible text has no v9/v11 refs', ui.visibleHasV9, false);

    await setPass(page, 'short');
    const shortHint = await page.evaluate("({tone:document.getElementById('cf-secret-hint').dataset.tone, text:document.getElementById('cf-secret-hint').textContent})");
    ok('short age passphrase is warning only', shortHint.tone === 'warn' && /short/i.test(shortHint.text), JSON.stringify(shortHint));
    await setPass(page, P);
    const goodHint = await page.evaluate("({tone:document.getElementById('cf-secret-hint').dataset.tone, text:document.getElementById('cf-secret-hint').textContent})");
    eq('valid age passphrase hint', goodHint.tone, 'ok');

    group('age CLI → browser: scrypt + ChaCha20-Poly1305 decrypt (raw and armored files)');
    for (const [id, entry] of Object.entries(manifest.cases)) {
      if (entry.expectFailure) continue;
      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      const path = join(ageDir, entry.file);
      await loadDecryptFile(page, path);
      const res = await clickDecryptAndWait(page, 180000);
      ok(`age CLI→web ${id}: decrypt success`, res.errorHidden && res.statusTone === 'ok' && res.status === `Verified & decrypted ${fmt(entry.plaintextSize)} bytes`, res.status + ' ' + res.error);
      const armored = entry.file.endsWith('.asc');
      eq(`age ${id}: armor badge`, res.badges.armor.status, armored ? 'pass' : 'skip');
      for (const step of ['header', 'recipient', 'scrypt', 'hmac', 'payload']) eq(`age ${id}: ${step} badge`, res.badges[step].status, 'pass');
      const hi = headerInfoOf(path);
      ok(`age ${id}: version meta`, res.meta.version.includes('age v1'), res.meta.version);
      ok(`age ${id}: recipient meta`, res.meta.recipient.includes('scrypt'), res.meta.recipient);
      eq(`age ${id}: work factor meta`, res.meta.work, `logN ${hi.logN} · N = ${fmt(2 ** hi.logN)}`);
      eq(`age ${id}: salt meta hex`, res.meta.salt, hi.saltHex);
      ok(`age ${id}: cipher meta`, res.meta.cipher.includes('ChaCha20-Poly1305') && res.meta.cipher.includes('STREAM'), res.meta.cipher);
      eq(`age ${id}: ciphertext size meta`, res.meta.filesize, fmt(binarySizeOf(path)) + ' bytes');
      eq(`age ${id}: plaintext size meta`, res.meta.ptsize, fmt(entry.plaintextSize) + ' bytes');
      if (armored) ok(`age ${id}: armor meta strict PEM`, res.meta.armor.includes('ASCII armor') && /strict PEM/i.test(res.meta.armor), res.meta.armor);
      else ok(`age ${id}: armor meta raw binary`, res.meta.armor.includes('Raw binary'), res.meta.armor);
      eq(`age ${id}: download enabled`, res.downloadDisabled, false);
      eq(`age ${id}: preview populated`, res.previewPlaceholder, 'false');
      if (entry.plaintextSize === 0) {
        ok(`age ${id}: empty preview`, res.preview.includes('empty'), res.preview);
        eq(`age ${id}: empty copy disabled`, res.copyDisabled, true);
      }
      const dl = await downloadByButton(page, 'cf-download-btn');
      eq(`age ${id}: download filename`, dl.name, expectedDecryptedName(entry.file));
      eq(`age ${id}: plaintext sha256`, sha(dl.bytes), entry.sha256);
      eq(`age ${id}: plaintext size`, dl.bytes.length, entry.plaintextSize);
    }

    group('age armor variants and wrong-format rejection');
    {
      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      const armored = readFileSync(join(ageDir, 'hello.txt.age.asc'), 'utf8');
      await setTextarea(page, 'cf-armor-input', armored);
      let res = await clickDecryptAndWait(page);
      ok('pasted age armor decrypts', res.errorHidden && res.statusTone === 'ok', res.error);
      eq('pasted age armor: armor badge pass', res.badges.armor.status, 'pass');
      let dl = await downloadByButton(page, 'cf-download-btn');
      eq('pasted age armor: default filename', dl.name, 'decrypted_output.bin');
      eq('pasted age armor: plaintext bytes', sha(dl.bytes), manifest.cases['hello-armor'].sha256);

      const pgpArmor = readFileSync(join(fixtureDir, 'hello.txt.cfo.asc'), 'utf8');
      await setTextarea(page, 'cf-armor-input', pgpArmor);
      res = await clickDecryptAndWait(page);
      ok('wrong-format armor rejected at armor step', !res.errorHidden && /Invalid age ASCII armor/i.test(res.error), res.error);
      eq('wrong-format armor: armor badge fail', res.badges.armor.status, 'fail');
      eq('wrong-format armor: header idle', res.badges.header.status, 'idle');
      eq('wrong-format armor: download disabled', res.downloadDisabled, true);

      const badFooter = join(ageDir, 'bad-armor-footer.asc');
      await loadDecryptFile(page, badFooter);
      res = await clickDecryptAndWait(page);
      ok('armor with missing footer rejected', !res.errorHidden && /Invalid age ASCII armor/i.test(res.error), res.error);
      eq('missing footer: armor badge fail', res.badges.armor.status, 'fail');
      eq('missing footer: download disabled', res.downloadDisabled, true);

      await setTextarea(page, 'cf-armor-input', readFileSync(join(ageDir, 'tampered-armor.asc'), 'utf8'));
      res = await clickDecryptAndWait(page);
      ok('tampered armored age file rejected', !res.errorHidden, res.error);
      eq('tampered armor: download disabled', res.downloadDisabled, true);
      ok('tampered armor: no plaintext preview', res.previewPlaceholder === 'true');
    }

    group('age policy rejections: wrong passphrase, non-symmetric recipients, tampering');
    {
      await openAgePage(page, 'decrypt');
      await setPass(page, 'definitely the wrong age passphrase');
      await loadDecryptFile(page, join(ageDir, 'hello.txt.age'));
      let res = await clickDecryptAndWait(page);
      ok('wrong age passphrase rejected', !res.errorHidden && res.statusTone === 'error' && res.status === 'Verification failed', res.error);
      ok('wrong age passphrase message', /passphrase is wrong, or the scrypt stanza was modified/i.test(res.error), res.error);
      eq('wrong pass: armor skip', res.badges.armor.status, 'skip');
      eq('wrong pass: header pass', res.badges.header.status, 'pass');
      eq('wrong pass: recipient pass', res.badges.recipient.status, 'pass');
      eq('wrong pass: scrypt fail', res.badges.scrypt.status, 'fail');
      eq('wrong pass: hmac idle', res.badges.hmac.status, 'idle');
      eq('wrong pass: payload idle', res.badges.payload.status, 'idle');
      eq('wrong pass: download disabled', res.downloadDisabled, true);
      eq('wrong pass: copy disabled', res.copyDisabled, true);
      ok('wrong pass: no plaintext preview', res.previewPlaceholder === 'true' && res.preview === 'Decrypted output will appear here after all verification checks pass.');

      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      await loadDecryptFile(page, join(ageDir, 'hello-x25519.age'));
      res = await clickDecryptAndWait(page);
      ok('non-symmetric age recipient rejected', !res.errorHidden && /Only passphrase-based \(symmetric\) age files are supported/i.test(res.error), res.error);
      eq('x25519: header pass', res.badges.header.status, 'pass');
      eq('x25519: recipient fail', res.badges.recipient.status, 'fail');
      eq('x25519: scrypt idle', res.badges.scrypt.status, 'idle');
      eq('x25519: download disabled', res.downloadDisabled, true);
      ok('x25519: no plaintext preview', res.previewPlaceholder === 'true');

      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      await loadDecryptFile(page, join(ageDir, 'tamper-hmac.age'));
      res = await clickDecryptAndWait(page);
      ok('tampered age header MAC rejected', !res.errorHidden && /age header HMAC-SHA256 verification failed/i.test(res.error), res.error);
      eq('tamper-hmac: header pass', res.badges.header.status, 'pass');
      eq('tamper-hmac: recipient pass', res.badges.recipient.status, 'pass');
      eq('tamper-hmac: scrypt pass (file key unwrapped)', res.badges.scrypt.status, 'pass');
      eq('tamper-hmac: hmac fail', res.badges.hmac.status, 'fail');
      eq('tamper-hmac: payload idle', res.badges.payload.status, 'idle');
      eq('tamper-hmac: download disabled', res.downloadDisabled, true);

      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      await loadDecryptFile(page, join(ageDir, 'tamper-payload.age'));
      res = await clickDecryptAndWait(page);
      ok('tampered age payload rejected', !res.errorHidden && /age payload decryption failed/i.test(res.error), res.error);
      eq('tamper-payload: scrypt pass', res.badges.scrypt.status, 'pass');
      eq('tamper-payload: hmac pass', res.badges.hmac.status, 'pass');
      eq('tamper-payload: payload fail', res.badges.payload.status, 'fail');
      eq('tamper-payload: download disabled', res.downloadDisabled, true);
      clearDownloads();
      await page.evaluate("document.getElementById('cf-download-btn').click(); true");
      await sleep(350);
      eq('tamper-payload: disabled download writes nothing', readdirSync(dlDir).length, 0);

      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      await loadDecryptFile(page, join(ageDir, 'truncated.age'));
      res = await clickDecryptAndWait(page);
      ok('truncated age payload rejected', !res.errorHidden && /age payload decryption failed/i.test(res.error), res.error);
      eq('truncated: scrypt pass', res.badges.scrypt.status, 'pass');
      eq('truncated: hmac pass', res.badges.hmac.status, 'pass');
      eq('truncated: payload fail', res.badges.payload.status, 'fail');
      eq('truncated: download disabled', res.downloadDisabled, true);

      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      await loadDecryptFile(page, join(ageDir, 'bad-version.age'));
      res = await clickDecryptAndWait(page);
      ok('bad age version rejected at header step', !res.errorHidden && /Unsupported or invalid age version line/i.test(res.error), res.error);
      eq('bad version: header fail', res.badges.header.status, 'fail');
      eq('bad version: recipient idle', res.badges.recipient.status, 'idle');
      eq('bad version: download disabled', res.downloadDisabled, true);

      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      await loadDecryptFile(page, join(ageDir, 'hello.txt.age'));
      res = await clickDecryptAndWait(page);
      ok('age recovery after failures', res.errorHidden && res.statusTone === 'ok', res.error);
    }

    group('browser → age CLI: symmetric age encryption (text, files, empty, large, passphrase generation)');
    {
      await openAgePage(page, 'encrypt');
      await setPass(page, P);
      const text = 'age web text: café — ✓ 🚀\nsecond line\twith tab\n';
      const textBytes = Buffer.from(text, 'utf8');
      await setTextarea(page, 'cf-enc-plaintext-input', text);
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted age text', res.errorHidden && res.statusTone === 'ok' && res.status === `Encrypted ${fmt(textBytes.length)} bytes`, res.status + ' ' + res.error);
      ok('age encrypt metadata', res.meta.includes(`Plaintext: ${fmt(textBytes.length)} bytes`) && res.meta.includes('Recipient: scrypt (logN 18)') && res.meta.includes('Binary .age:'), res.meta);
      ok('age armor preview is age PEM', res.armorText.startsWith('-----BEGIN AGE ENCRYPTED FILE-----') && res.armorText.includes('-----END AGE ENCRYPTED FILE-----'));
      eq('age output buttons enabled', res.copyDisabled || res.dlArmorDisabled || res.dlBinDisabled || res.sendDisabled, false);

      const arm = await downloadByButton(page, 'cf-enc-dl-armor-btn');
      eq('age armor download filename for text', arm.name, 'message.txt.age.asc');
      let dec = ageCliDecrypt(join(dlDir, arm.name), P, nextLabel('agecli-text-armor'));
      ok('age CLI decrypts browser armored text output', Buffer.compare(dec, textBytes) === 0, `${dec.length} vs ${textBytes.length}`);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('age binary download filename for text', bin.name, 'message.txt.age');
      dec = ageCliDecrypt(join(dlDir, bin.name), P, nextLabel('agecli-text-bin'));
      ok('age CLI decrypts browser binary text output', Buffer.compare(dec, textBytes) === 0);
      const binaryText = bin.bytes.toString('latin1');
      ok('browser age header is v1 + scrypt + logN 18', /^age-encryption\.org\/v1\n-> scrypt [A-Za-z0-9+/]+ 18\n/.test(binaryText), JSON.stringify(binaryText.slice(0, 100)));
      ok('browser age header contains only one scrypt stanza', (binaryText.match(/-> /g) || []).length === 1 && (binaryText.match(/^--- [A-Za-z0-9+/]{43}$/m) || []).length === 1);
      const hdrInfo = headerInfoOf(join(dlDir, bin.name));
      eq('browser age scrypt salt is 16 bytes', hdrInfo.saltHex.length, 32);
      // The armor is a strict PEM rendering of the same ciphertext bytes.
      const armLines = arm.bytes.toString('utf8').trim().split(/\r\n|\n|\r/).map((l) => l.trim());
      const armoredDecoded = Buffer.from(armLines.filter((l) => !l.startsWith('-----')).join(''), 'base64');
      ok('browser age armor and binary encode the same ciphertext', Buffer.compare(armoredDecoded, bin.bytes) === 0);

      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN AGE ENCRYPTED FILE-----')");
      res = await clickDecryptAndWait(page);
      ok('age handoff to decryptor succeeds', res.errorHidden && res.statusTone === 'ok', res.error);
      const round = await downloadByButton(page, 'cf-download-btn');
      eq('age handoff download filename', round.name, 'message.txt');
      ok('age handoff plaintext matches', Buffer.compare(round.bytes, textBytes) === 0);
    }
    {
      await openAgePage(page, 'encrypt');
      await setPass(page, P);
      await page.setFileInput('#cf-enc-file-input', [join(fixtureDir, 'hello.txt')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('hello.txt')");
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted age hello.txt file', res.errorHidden && res.statusTone === 'ok' && res.status === 'Encrypted 60 bytes', res.status + ' ' + res.error);
      let arm = await downloadByButton(page, 'cf-enc-dl-armor-btn');
      eq('age file armor filename', arm.name, 'hello.txt.age.asc');
      let dec = ageCliDecrypt(join(dlDir, arm.name), P, nextLabel('agecli-hello-armor'));
      eq('age CLI decrypts browser stored armor', sha(dec), sha(readFileSync(join(fixtureDir, 'hello.txt'))));
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('age file binary filename', bin.name, 'hello.txt.age');
      dec = ageCliDecrypt(join(dlDir, bin.name), P, nextLabel('agecli-hello-bin'));
      eq('age CLI decrypts browser stored binary', sha(dec), sha(readFileSync(join(fixtureDir, 'hello.txt'))));
    }
    {
      await openAgePage(page, 'encrypt');
      await setPass(page, P);
      await page.setFileInput('#cf-enc-file-input', [join(fixtureDir, 'empty.bin')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('empty.bin')");
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted empty age file', res.errorHidden && res.statusTone === 'ok' && res.status === 'Encrypted 0 bytes', res.status + ' ' + res.error);
      ok('empty age metadata', res.meta.includes('Plaintext: 0 bytes') && res.meta.includes('Recipient: scrypt'), res.meta);
      let arm = await downloadByButton(page, 'cf-enc-dl-armor-btn');
      eq('empty age armor filename', arm.name, 'empty.bin.age.asc');
      let dec = ageCliDecrypt(join(dlDir, arm.name), P, nextLabel('agecli-empty-armor'));
      eq('age CLI decrypts empty browser armor', dec.length, 0);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('empty age binary filename', bin.name, 'empty.bin.age');
      dec = ageCliDecrypt(join(dlDir, bin.name), P, nextLabel('agecli-empty-bin'));
      eq('age CLI decrypts empty browser binary', dec.length, 0);
      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN AGE ENCRYPTED FILE-----')");
      res = await clickDecryptAndWait(page);
      ok('empty age handoff decrypts', res.errorHidden && res.statusTone === 'ok' && res.status === 'Verified & decrypted 0 bytes', res.status + ' ' + res.error);
      ok('empty age preview marker', res.preview.includes('empty'), res.preview);
      eq('empty age copy disabled', res.copyDisabled, true);
      const round = await downloadByButton(page, 'cf-download-btn');
      eq('empty age decrypted name', round.name, 'empty.bin');
      eq('empty age decrypted length', round.bytes.length, 0);
    }
    {
      await openAgePage(page, 'encrypt');
      await setPass(page, P);
      await page.setFileInput('#cf-enc-file-input', [join(fixtureDir, 'multi-2.5m.bin')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('multi-2.5m.bin')", 30000);
      const res = await clickEncryptAndWait(page, 240000);
      ok('browser encrypted age 2.5 MiB file', res.errorHidden && res.statusTone === 'ok' && res.status === `Encrypted ${fmt(2621440)} bytes`, res.status + ' ' + res.error);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('large age binary filename', bin.name, 'multi-2.5m.bin.age');
      const dec = ageCliDecrypt(join(dlDir, bin.name), P, nextLabel('agecli-large'));
      eq('age CLI decrypts large browser binary sha256', sha(dec), sha(readFileSync(join(fixtureDir, 'multi-2.5m.bin'))));
    }
    {
      await openAgePage(page, 'encrypt');
      await page.evaluate("document.getElementById('cf-gen-key-btn').click(); true");
      const gen = await page.evaluate("({v:document.getElementById('cf-secret-input').value, tone:document.getElementById('cf-secret-hint').dataset.tone, hint:document.getElementById('cf-secret-hint').textContent})");
      eq('generated age passphrase hint ok', gen.tone, 'ok');
      ok('generated age passphrase is grouped Base32', gen.v.split('-').length === 13 && gen.v.replace(/-/g, '').length === 52, gen.v);
      await setTextarea(page, 'cf-enc-plaintext-input', 'generated age passphrase plaintext');
      let res = await clickEncryptAndWait(page);
      ok('age encrypt with generated passphrase', res.errorHidden && res.statusTone === 'ok', res.status + ' ' + res.error);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      const dec = ageCliDecrypt(join(dlDir, bin.name), gen.v, nextLabel('agecli-generated'));
      eq('age CLI decrypts with generated passphrase', dec.toString('utf8'), 'generated age passphrase plaintext');
      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN AGE ENCRYPTED FILE-----')");
      res = await clickDecryptAndWait(page);
      ok('generated age passphrase handoff decrypts', res.errorHidden && res.statusTone === 'ok', res.error);

      await openAgePage(page, 'encrypt');
      await setTextarea(page, 'cf-enc-plaintext-input', 'no passphrase');
      res = await clickEncryptAndWait(page);
      ok('age encrypt without passphrase errors', !res.errorHidden && /Invalid passphrase/i.test(res.error), res.error);
      eq('age no-passphrase output disabled', res.dlArmorDisabled && res.dlBinDisabled, true);
    }

    group('format switch clears age results and restores Cipherforge UI');
    {
      await openAgePage(page, 'decrypt');
      await setPass(page, P);
      await setTextarea(page, 'cf-armor-input', readFileSync(join(ageDir, 'hello.txt.age.asc'), 'utf8'));
      let res = await clickDecryptAndWait(page);
      ok('age result present before switch', res.errorHidden && res.statusTone === 'ok');
      await switchFormat(page, 'cipherforge');
      const after = await page.evaluate(`({
        pressed: document.getElementById('cf-format-cipherforge').getAttribute('aria-pressed'),
        agePressed: document.getElementById('cf-format-age').getAttribute('aria-pressed'),
        keyTitle: document.getElementById('cf-key-title-text').textContent,
        decrypt: document.getElementById('cf-decrypt-btn').textContent,
        encrypt: document.getElementById('cf-encrypt-btn').textContent,
        cfChecklistHidden: document.getElementById('cf-checklist').hidden,
        ageChecklistHidden: document.getElementById('age-checklist').hidden,
        previewPlaceholder: document.getElementById('cf-plaintext-out').dataset.placeholder,
        downloadDisabled: document.getElementById('cf-download-btn').disabled,
        ageMetaHidden: document.getElementById('age-meta').hidden,
      })`);
      ok('switching back restores Cipherforge labels', after.pressed === 'true' && after.agePressed === 'false' && after.keyTitle === 'Secret key' && after.decrypt === 'Verify & decrypt Cipherforge' && after.encrypt === 'Encrypt with Cipherforge');
      eq('switch restores Cipherforge checklist', after.cfChecklistHidden, false);
      eq('switch hides age checklist', after.ageChecklistHidden, true);
      eq('switch hides age metadata', after.ageMetaHidden, true);
      eq('switch wipes old age preview', after.previewPlaceholder, 'true');
      eq('switch disables download', after.downloadDisabled, true);
    }

    group('Final age page health (CSP, console, network, exceptions)');
    const health = await page.evaluate(`({resources: performance.getEntriesByType('resource').map(e => e.name), styleAttrs: document.querySelectorAll('[style]').length, scripts: document.querySelectorAll('script').length})`);
    eq('no fetched resources', health.resources.length, 0);
    eq('no style attributes', health.styleAttrs, 0);
    eq('three scripts present', health.scripts, 3);
    const external = page.events.filter((e) => e.method === 'Network.requestWillBeSent').map((e) => e.params.request.url).filter((u) => !u.startsWith('file:') && !u.startsWith('blob:') && !u.startsWith('data:'));
    ok('no external network requests', external.length === 0, JSON.stringify([...new Set(external)]));
    const logErrors = page.events.filter((e) => e.method === 'Log.entryAdded' && e.params.entry.level === 'error').map((e) => e.params.entry.text);
    ok('no browser log errors (including CSP)', logErrors.length === 0, JSON.stringify(logErrors.slice(0, 5)));
    const exceptions = page.events.filter((e) => e.method === 'Runtime.exceptionThrown');
    ok('no uncaught exceptions', exceptions.length === 0, exceptions.slice(0, 2).map((e) => e.params.exceptionDetails.text).join('; '));
  } finally {
    await page.close();
  }
  const failed = results.filter((r) => !r.pass);
  console.log('\n==============================');
  console.log(`TOTAL ${results.length} checks, ${failed.length} failed`);
  if (failed.length) { for (const f of failed) console.log('FAILED:', f.group, '::', f.name, '::', f.detail); process.exit(1); }
})().catch((e) => { console.error('\nTEST RUN ABORTED:', e && e.stack ? e.stack : e); process.exit(1); });
