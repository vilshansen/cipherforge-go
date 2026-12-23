import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';
import { GPG_PATH, GPG_CONF_PATH } from './tools.mjs';
import * as openpgp from './vendor-openpgp/openpgp.min.mjs';

const gpg = GPG_PATH;
const gpgconf = GPG_CONF_PATH;
if (!gpg || !gpgconf) throw new Error('GnuPG not found. Set GPG_PATH and GPG_CONF_PATH.');
const fixtureDir = resolve('.build/web-prod/fixtures');
const pgpDir = resolve('.build/web-prod/pgp-fixtures');
const testOut = resolve('.build/web-prod/pgp-test-out');
const dlDir = resolve('.build/web-prod/pgp-test-downloads');
const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const manifest = JSON.parse(readFileSync(join(pgpDir, 'manifest.json'), 'utf8'));
const P = manifest.passphrase;
const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const enc = new TextEncoder();

const gpgHome = mkdtempSync(join(tmpdir(), 'cfo-gpg-test-'));
const msys = (p) => '/c/' + resolve(p).replace(/\\/g, '/').slice(3);
const gpgEnv = { ...process.env, GNUPGHOME: msys(gpgHome) };
function mapArgs(args) { return args.map((a) => (/^[A-Za-z]:[\\/]/.test(a) ? msys(a) : a)); }
function gpgDecryptFile(cipherPath, passphrase, label) {
  const outDir = join(testOut, label);
  mkdirSync(outDir, { recursive: true });
  const out = join(outDir, 'plain.bin');
  rmSync(out, { force: true });
  const args = ['--homedir', gpgHome, '--batch', '--yes', '--no-tty', '--pinentry-mode', 'loopback', '--passphrase', passphrase, '--decrypt', '--output', out, cipherPath];
  const r = spawnSync(gpg, mapArgs(args), { encoding: 'utf8', env: gpgEnv, maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) throw new Error(`GPG decrypt failed (${r.status}) for ${label}: ${r.stderr}`);
  return { plain: readFileSync(out), stderr: r.stderr };
}

const results = [];
let currentGroup = '';
function group(name) { currentGroup = name; console.log('\n== ' + name + ' =='); }
function ok(name, cond, detail) {
  results.push({ group: currentGroup, name, pass: !!cond, detail });
  console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : ''));
  if (!cond) throw new Error('Check failed: ' + name + (detail ? ' — ' + detail : ''));
}
function eq(name, got, want) {
  ok(name, got === want, got === want ? '' : `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`);
}
let labelCounter = 0;
const nextLabel = (p) => p + '-' + (++labelCounter);
function clearDownloads() { rmSync(dlDir, { recursive: true, force: true }); mkdirSync(dlDir, { recursive: true }); }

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
  await page.evaluate("document.getElementById('cf-mode-decrypt').click(); true");
}
async function switchFormat(page, format) {
  await page.evaluate(`document.getElementById('cf-format-${format}').click(); true`);
  await page.waitFor(`document.getElementById('cf-format-${format}').getAttribute('aria-pressed') === 'true'`);
  await sleep(80);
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
    for (const li of document.querySelectorAll('#pgp-checklist li')) {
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
        armor: document.getElementById('pgp-meta-armor').textContent,
        cipher: document.getElementById('pgp-meta-cipher').textContent,
        skesk: document.getElementById('pgp-meta-skesk').textContent,
        s2k: document.getElementById('pgp-meta-s2k').textContent,
        integrity: document.getElementById('pgp-meta-integrity').textContent,
        filesize: document.getElementById('pgp-meta-filesize').textContent,
        ptsize: document.getElementById('pgp-meta-ptsize').textContent,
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
  const name = basename(path);
  if (/\.asc$/i.test(path)) {
    const len = readFileSync(path, 'utf8').length;
    await page.setFileInput('#cf-file-input', [path]);
    await page.waitFor(`(() => { const ta = document.getElementById('cf-armor-input'); return !ta.hidden && ta.value.length === ${len}; })()`, 30000);
  } else {
    await page.setFileInput('#cf-file-input', [path]);
    await page.waitFor(`(() => { const b = document.getElementById('cf-loaded-file-banner'); const e = document.getElementById('cf-error-box'); return !e.hidden || (!b.hidden && document.getElementById('cf-loaded-file-info').textContent.includes(${JSON.stringify(name)})); })()`, 30000);
  }
}
function expectedDecryptedName(fileName) {
  const clean = fileName.replace(/(?:\.(?:pgp|gpg|asc|cfo))+$/i, '');
  return clean || (fileName + '.decrypted');
}
function binarySizeOf(path) {
  const raw = readFileSync(path);
  if (!/\.asc$/i.test(path)) return raw.length;
  const lines = raw.toString('utf8').trim().split(/\r\n|\n|\r/).map((l) => l.trim());
  const start = lines.indexOf('');
  const end = lines.findIndex((l) => l.startsWith('-----END'));
  const b64 = lines.slice(start + 1, end).filter((l) => l !== '' && !l.startsWith('=')).join('');
  return Buffer.from(b64, 'base64').length;
}

async function inspectBrowserPgp(bytes, passphrase) {
  const message = await openpgp.readMessage({ binaryMessage: new Uint8Array(bytes) });
  const keys = await openpgp.decryptSessionKeys({ message, passwords: [passphrase] });
  const out = {
    algos: keys.map((k) => k.algorithm),
    pkesk: message.packets.filterByTag(openpgp.enums.packet.publicKeyEncryptedSessionKey).length,
    versions: message.packets.map((p) => p.version),
    skeskFields: message.packets.filterByTag(openpgp.enums.packet.symEncryptedSessionKey).map((p) => ({ version: p.version, sessionKeyAlgorithm: p.sessionKeyAlgorithm, sessionKeyEncryptionAlgorithm: p.sessionKeyEncryptionAlgorithm, s2k: p.s2k && { type: p.s2k.type, algorithm: p.s2k.algorithm } })),
  };
  keys.forEach((k) => k.data.fill(0));
  return out;
}

async function openPgpPage(page) {
  await reload(page);
  await switchFormat(page, 'openpgp');
}

(async () => {
  rmSync(testOut, { recursive: true, force: true });
  mkdirSync(testOut, { recursive: true });
  clearDownloads();
  let page = null;
  try {
    page = await openPage(pageUrl, { downloadDir: dlDir, width: 1280, height: 1100 });

    group('OpenPGP format switch, UI copy and passphrase validation');
    const init = await page.evaluate(`({
      scripts: document.querySelectorAll('script').length,
      format: document.getElementById('cf-format-cipherforge').getAttribute('aria-pressed'),
      pgpHidden: document.getElementById('pgp-checklist').hidden,
      hint: document.getElementById('cf-secret-hint').textContent,
      cfDesc: document.getElementById('cf-key-desc').textContent,
      openpgp: typeof globalThis.openpgp,
    })`);
    eq('three scripts (two vendors + app)', init.scripts, 3);
    eq('default format is Cipherforge', init.format, 'true');
    ok('OpenPGP library loaded', init.openpgp === 'object');
    eq('OpenPGP checklist hidden in Cipherforge mode', init.pgpHidden, true);
    await switchFormat(page, 'openpgp');
    const ui = await page.evaluate(`({
      pressed: document.getElementById('cf-format-openpgp').getAttribute('aria-pressed'),
      cfPressed: document.getElementById('cf-format-cipherforge').getAttribute('aria-pressed'),
      keyTitle: document.getElementById('cf-key-title').textContent,
      keyDesc: document.getElementById('cf-key-desc').textContent,
      gen: document.getElementById('cf-gen-key-btn').textContent,
      vis: document.getElementById('cf-toggle-key-vis-btn').textContent,
      copy: document.getElementById('cf-copy-key-btn').textContent,
      formatControlsGone: !document.getElementById('cf-secret-format-controls'),
      payloadTitle: document.getElementById('cf-payload-title').textContent,
      decrypt: document.getElementById('cf-decrypt-btn').textContent,
      encrypt: document.getElementById('cf-encrypt-btn').textContent,
      outputTitle: document.getElementById('cf-enc-output-title').textContent,
      dlArmor: document.getElementById('cf-enc-dl-armor-btn').textContent,
      dlBin: document.getElementById('cf-enc-dl-bin-btn').textContent,
      metadataTitle: document.getElementById('cf-metadata-title').textContent,
      pgpChecklistHidden: document.getElementById('pgp-checklist').hidden,
      cfChecklistHidden: document.getElementById('cf-checklist').hidden,
      cfMetaHidden: document.getElementById('cf-meta-cipherforge').hidden,
      pgpMetaHidden: document.getElementById('pgp-meta').hidden,
      hint: document.getElementById('cf-secret-hint').textContent,
      hintTone: document.getElementById('cf-secret-hint').dataset.tone,
      len: document.getElementById('cf-secret-len').textContent,
      placeholder: document.getElementById('cf-armor-input').placeholder,
      brand: document.getElementById('cf-brand-meta').textContent,
      footer: document.getElementById('cf-footer-meta').textContent,
    })`);
    eq('OpenPGP format button pressed', ui.pressed, 'true');
    eq('Cipherforge format button unpressed', ui.cfPressed, 'false');
    ok('key title says OpenPGP passphrase', ui.keyTitle.includes('OpenPGP passphrase'));
    ok('key description mentions AES-256 and exact passphrase', ui.keyDesc.includes('AES-256') && ui.keyDesc.includes('exactly as typed'));
    eq('generate button says passphrase', ui.gen, 'Generate random passphrase');
    eq('visibility button says passphrase', ui.vis, 'Show passphrase');
    eq('copy button says passphrase', ui.copy, 'Copy passphrase');
    ok('Base32/hex controls removed for OpenPGP too', ui.formatControlsGone === true);
    eq('payload title OpenPGP', ui.payloadTitle, 'Encrypted OpenPGP message');
    eq('decrypt button OpenPGP', ui.decrypt, 'Decrypt OpenPGP message');
    eq('encrypt button OpenPGP AES-256', ui.encrypt, 'Encrypt with OpenPGP (AES-256)');
    eq('output title OpenPGP', ui.outputTitle, 'ASCII-armored OpenPGP output');
    eq('armor download label .asc', ui.dlArmor, 'Download .asc');
    eq('binary download label .pgp', ui.dlBin, 'Download .pgp');
    eq('metadata title OpenPGP', ui.metadataTitle, 'Parsed OpenPGP metadata');
    eq('OpenPGP checklist visible', ui.pgpChecklistHidden, false);
    eq('Cipherforge checklist hidden', ui.cfChecklistHidden, true);
    eq('Cipherforge metadata hidden', ui.cfMetaHidden, true);
    eq('OpenPGP metadata visible', ui.pgpMetaHidden, false);
    ok('empty passphrase hint', ui.hintTone === 'muted' && ui.hint.includes('OpenPGP passphrase'));
    ok('armor placeholder is PGP', ui.placeholder.startsWith('-----BEGIN PGP MESSAGE-----'));
    ok('brand subtitle switches', ui.brand.includes('OpenPGP') && ui.brand.includes('AES-256'));
    ok('footer switches', ui.footer.includes('OpenPGP') && ui.footer.includes('SEIPD v1'));

    await setPass(page, 'short');
    const shortHint = await page.evaluate("({tone:document.getElementById('cf-secret-hint').dataset.tone, text:document.getElementById('cf-secret-hint').textContent, len:document.getElementById('cf-secret-len').textContent})");
    ok('short passphrase is only a warning', shortHint.tone === 'warn' && /short/i.test(shortHint.text), JSON.stringify(shortHint));
    await setPass(page, '   ');
    const wsHint = await page.evaluate("({tone:document.getElementById('cf-secret-hint').dataset.tone, text:document.getElementById('cf-secret-hint').textContent})");
    ok('whitespace-only passphrase rejected', wsHint.tone === 'error' && /whitespace/i.test(wsHint.text), JSON.stringify(wsHint));
    await setPass(page, P);
    const goodHint = await page.evaluate("({tone:document.getElementById('cf-secret-hint').dataset.tone, text:document.getElementById('cf-secret-hint').textContent})");
    eq('valid passphrase hint', goodHint.tone, 'ok');

    group('GnuPG → browser: symmetric AES-256 decrypt (raw and armored files)');
    for (const [id, entry] of Object.entries(manifest.cases)) {
      if (entry.expectFailure) continue;
      if (id === 'aes128-asc' || id === 'aes192-gpg' || id === 'hello-nocrc') continue;
      await openPgpPage(page);
      await setPass(page, P);
      await loadDecryptFile(page, join(pgpDir, entry.file));
      const res = await clickDecryptAndWait(page, 180000);
      ok(`GPG→web ${id}: decrypt success`, res.errorHidden && res.statusTone === 'ok' && res.status === `Verified & decrypted ${fmt(entry.plaintextSize)} bytes`, res.status + ' ' + res.error);
      const armored = entry.file.endsWith('.asc');
      eq(`GPG→web ${id}: armor badge`, res.badges.armor.status, armored ? 'pass' : 'skip');
      for (const step of ['packets', 'skesk', 'cipher', 'integrity', 'literal']) eq(`GPG→web ${id}: ${step} badge`, res.badges[step].status, 'pass');
      ok(`GPG→web ${id}: cipher metadata`, res.meta.cipher.includes('AES-256'), res.meta.cipher);
      ok(`GPG→web ${id}: SKESK metadata`, res.meta.skesk === 'SKESK v4', res.meta.skesk);
      ok(`GPG→web ${id}: S2K metadata`, /Iterated and salted/.test(res.meta.s2k) && /SHA-256/.test(res.meta.s2k) && /count byte/.test(res.meta.s2k), res.meta.s2k);
      ok(`GPG→web ${id}: integrity metadata`, res.meta.integrity.includes('MDC verified'), res.meta.integrity);
      if (armored) ok(`GPG→web ${id}: armor metadata has CRC`, res.meta.armor.includes('CRC-24 OK')); else ok(`GPG→web ${id}: raw armor metadata`, res.meta.armor.includes('Raw binary'));
      eq(`GPG→web ${id}: ciphertext size meta`, res.meta.filesize, fmt(binarySizeOf(join(pgpDir, entry.file))) + ' bytes');
      eq(`GPG→web ${id}: plaintext size meta`, res.meta.ptsize, fmt(entry.plaintextSize) + ' bytes');
      eq(`GPG→web ${id}: download enabled`, res.downloadDisabled, false);
      eq(`GPG→web ${id}: preview populated`, res.previewPlaceholder, 'false');
      if (entry.plaintextSize === 0) {
        ok(`GPG→web ${id}: empty preview`, res.preview.includes('empty'));
        eq(`GPG→web ${id}: empty copy disabled`, res.copyDisabled, true);
      }
      const dl = await downloadByButton(page, 'cf-download-btn');
      eq(`GPG→web ${id}: download filename`, dl.name, expectedDecryptedName(entry.file));
      eq(`GPG→web ${id}: plaintext sha256`, sha(dl.bytes), entry.sha256);
      eq(`GPG→web ${id}: plaintext size`, dl.bytes.length, entry.plaintextSize);
    }

    group('OpenPGP armor variants: paste, optional CRC, bad CRC, wrong format');
    {
      await openPgpPage(page);
      await setPass(page, P);
      const asc = readFileSync(join(pgpDir, 'hello.txt.asc'), 'utf8');
      await setTextarea(page, 'cf-armor-input', asc);
      let res = await clickDecryptAndWait(page);
      ok('pasted GPG armor decrypts', res.errorHidden && res.statusTone === 'ok', res.error);
      eq('pasted GPG armor: CRC badge pass', res.badges.armor.status, 'pass');
      let dl = await downloadByButton(page, 'cf-download-btn');
      eq('pasted GPG armor: default output filename', dl.name, 'decrypted_output.bin');
      eq('pasted GPG armor: plaintext bytes', sha(dl.bytes), manifest.cases['hello-asc'].sha256);

      const noCrcText = readFileSync(join(pgpDir, 'hello-nocrc.asc'), 'utf8');
      await setTextarea(page, 'cf-armor-input', noCrcText);
      res = await clickDecryptAndWait(page);
      ok('OpenPGP armor without CRC still decrypts', res.errorHidden && res.statusTone === 'ok', res.error);
      eq('OpenPGP armor without CRC: warn badge', res.badges.armor.status, 'warn');
      ok('OpenPGP no-CRC label', /NO CRC/i.test(res.badges.armor.label), res.badges.armor.label);

      const badCrc = readFileSync(join(pgpDir, 'hello-badcrc.asc'), 'utf8');
      await setTextarea(page, 'cf-armor-input', badCrc);
      res = await clickDecryptAndWait(page);
      ok('OpenPGP bad CRC rejected', !res.errorHidden && /CRC-24 checksum mismatch/i.test(res.error), res.error);
      eq('OpenPGP bad CRC: armor badge fail', res.badges.armor.status, 'fail');
      eq('OpenPGP bad CRC: packet step untouched', res.badges.packets.status, 'idle');
      eq('OpenPGP bad CRC: download disabled', res.downloadDisabled, true);
      ok('OpenPGP bad CRC: preview placeholder', res.previewPlaceholder === 'true');

      // A Cipherforge armored message must not be accepted by the OpenPGP parser.
      const cfAsc = readFileSync(join(fixtureDir, 'hello.txt.cfo.asc'), 'utf8');
      await setTextarea(page, 'cf-armor-input', cfAsc);
      res = await clickDecryptAndWait(page);
      ok('Cipherforge armor rejected by OpenPGP format', !res.errorHidden && /not OpenPGP ASCII armor|Unsupported armor type/i.test(res.error), res.error);
      eq('wrong-format armor: badge fail', res.badges.armor.status, 'fail');
    }

    group('OpenPGP rejects wrong passphrase, non-AES-256 ciphers, and tampering');
    {
      // Wrong passphrase -> SKESK step fails.
      await openPgpPage(page);
      await setPass(page, 'definitely the wrong passphrase');
      await loadDecryptFile(page, join(pgpDir, 'hello.txt.gpg'));
      let res = await clickDecryptAndWait(page);
      ok('wrong passphrase rejected', !res.errorHidden && res.statusTone === 'error' && res.status === 'Verification failed', res.error);
      ok('wrong passphrase error message mentions wrong passphrase', /passphrase is wrong/i.test(res.error), res.error);
      eq('wrong passphrase: armor skip', res.badges.armor.status, 'skip');
      eq('wrong passphrase: packets pass', res.badges.packets.status, 'pass');
      // GPG's SKESK v4 derives the session key directly from the passphrase, so
      // a wrong passphrase surfaces as an MDC failure at the integrity step.
      eq('wrong passphrase: skesk derives a candidate key', res.badges.skesk.status, 'pass');
      eq('wrong passphrase: cipher policy passes', res.badges.cipher.status, 'pass');
      eq('wrong passphrase: integrity fail', res.badges.integrity.status, 'fail');
      eq('wrong passphrase: literal idle', res.badges.literal.status, 'idle');
      eq('wrong passphrase: download disabled', res.downloadDisabled, true);
      eq('wrong passphrase: copy disabled', res.copyDisabled, true);
      ok('wrong passphrase: no plaintext preview', res.previewPlaceholder === 'true' && res.preview === 'Decrypted output will appear here after all verification checks pass.');

      // AES-128 GPG armored -> rejected by the cipher policy.
      await openPgpPage(page);
      await setPass(page, P);
      await loadDecryptFile(page, join(pgpDir, 'aes128.asc'));
      res = await clickDecryptAndWait(page);
      ok('AES-128 armored rejected', !res.errorHidden && /Unsupported OpenPGP symmetric cipher \(aes128\)\. Only AES-256/i.test(res.error), res.error);
      eq('AES-128: armor pass', res.badges.armor.status, 'pass');
      eq('AES-128: packets pass', res.badges.packets.status, 'pass');
      eq('AES-128: skesk pass', res.badges.skesk.status, 'pass');
      eq('AES-128: cipher fail', res.badges.cipher.status, 'fail');
      eq('AES-128: integrity idle', res.badges.integrity.status, 'idle');
      eq('AES-128: download disabled', res.downloadDisabled, true);
      ok('AES-128: preview placeholder', res.previewPlaceholder === 'true');

      // AES-192 raw binary -> rejected with armor skip.
      await openPgpPage(page);
      await setPass(page, P);
      await loadDecryptFile(page, join(pgpDir, 'aes192.gpg'));
      res = await clickDecryptAndWait(page);
      ok('AES-192 binary rejected', !res.errorHidden && /Unsupported OpenPGP symmetric cipher \(aes192\)\. Only AES-256/i.test(res.error), res.error);
      eq('AES-192: armor skip', res.badges.armor.status, 'skip');
      eq('AES-192: cipher fail', res.badges.cipher.status, 'fail');
      eq('AES-192: download disabled', res.downloadDisabled, true);

      // Tampered AES-256 ciphertext -> MDC integrity failure.
      await openPgpPage(page);
      await setPass(page, P);
      await loadDecryptFile(page, join(pgpDir, 'tamper-integrity.gpg'));
      res = await clickDecryptAndWait(page);
      ok('tampered OpenPGP ciphertext rejected', !res.errorHidden && /OpenPGP integrity check failed \(MDC mismatch\)/i.test(res.error), res.error);
      eq('tampered: armor skip', res.badges.armor.status, 'skip');
      eq('tampered: packets pass', res.badges.packets.status, 'pass');
      eq('tampered: skesk pass', res.badges.skesk.status, 'pass');
      eq('tampered: cipher pass', res.badges.cipher.status, 'pass');
      eq('tampered: integrity fail', res.badges.integrity.status, 'fail');
      eq('tampered: literal idle', res.badges.literal.status, 'idle');
      eq('tampered: download disabled', res.downloadDisabled, true);
      ok('tampered: preview placeholder', res.previewPlaceholder === 'true');
      clearDownloads();
      await page.evaluate("document.getElementById('cf-download-btn').click(); true");
      await sleep(350);
      eq('tampered: disabled download writes nothing', readdirSync(dlDir).length, 0);

      // Recovery after a failure with a healthy message.
      await setPass(page, P);
      await loadDecryptFile(page, join(pgpDir, 'hello.txt.gpg'));
      res = await clickDecryptAndWait(page);
      ok('OpenPGP recovery after failure', res.errorHidden && res.statusTone === 'ok', res.error);
    }

    group('Browser → GnuPG: OpenPGP symmetric AES-256 encryption (text, files, empty, large)');
    {
      // Text input, armored + binary output, then decryptor handoff.
      await openPgpPage(page);
      await setPass(page, P);
      const text = 'OpenPGP web text: café — ✓ 🚀\nsecond line\twith tab\n';
      const textBytes = Buffer.from(text, 'utf8');
      await setTextarea(page, 'cf-enc-plaintext-input', text);
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted OpenPGP text', res.errorHidden && res.statusTone === 'ok' && res.status === `Encrypted ${fmt(textBytes.length)} bytes`, res.status + ' ' + res.error);
      ok('OpenPGP encrypt metadata includes AES-256 and sizes', res.meta.includes(`Plaintext: ${fmt(textBytes.length)} bytes`) && res.meta.includes('Cipher: AES-256') && res.meta.includes('Binary .pgp:'), res.meta);
      ok('OpenPGP armor preview is PGP armor', res.armorText.startsWith('-----BEGIN PGP MESSAGE-----') && res.armorText.includes('-----END PGP MESSAGE-----'));
      eq('OpenPGP output buttons enabled', res.copyDisabled || res.dlArmorDisabled || res.dlBinDisabled || res.sendDisabled, false);
      const arm = await downloadByButton(page, 'cf-enc-dl-armor-btn');
      eq('OpenPGP armor download filename for text', arm.name, 'message.txt.asc');
      let dec = gpgDecryptFile(join(dlDir, arm.name), P, nextLabel('gpg-text-armor'));
      ok('GnuPG decrypts browser armored text output', Buffer.compare(dec.plain, textBytes) === 0, `${dec.plain.length} vs ${textBytes.length}`);
      ok('GnuPG reports AES256 for browser armor', /AES256/.test(dec.stderr), dec.stderr);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('OpenPGP binary download filename for text', bin.name, 'message.txt.pgp');
      dec = gpgDecryptFile(join(dlDir, bin.name), P, nextLabel('gpg-text-bin'));
      ok('GnuPG decrypts browser binary text output', Buffer.compare(dec.plain, textBytes) === 0);
      const insp = await inspectBrowserPgp(bin.bytes, P);
      eq('browser OpenPGP binary uses AES-256 session key', insp.algos.join(','), 'aes256');
      eq('browser output has no public-key packet', insp.pkesk, 0);
      ok('browser output packets are SKESK v4 + SEIPD v1', insp.skeskFields.length === 1 && insp.skeskFields[0].version === 4 && insp.versions.includes(1), JSON.stringify(insp));
      ok('browser SKESK uses iterated+salted S2K', insp.skeskFields[0].s2k.type === 'iterated', JSON.stringify(insp.skeskFields));
      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN PGP MESSAGE-----')");
      res = await clickDecryptAndWait(page);
      ok('OpenPGP handoff to decryptor succeeds', res.errorHidden && res.statusTone === 'ok', res.error);
      const round = await downloadByButton(page, 'cf-download-btn');
      eq('OpenPGP handoff download filename', round.name, 'message.txt');
      ok('OpenPGP handoff plaintext matches', Buffer.compare(round.bytes, textBytes) === 0);
    }
    {
      // File input: hello.txt.
      await openPgpPage(page);
      await setPass(page, P);
      await page.setFileInput('#cf-enc-file-input', [join(fixtureDir, 'hello.txt')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('hello.txt')");
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted OpenPGP hello.txt file', res.errorHidden && res.statusTone === 'ok' && res.status === 'Encrypted 60 bytes', res.status + ' ' + res.error);
      let arm = await downloadByButton(page, 'cf-enc-dl-armor-btn');
      eq('OpenPGP file armor filename', arm.name, 'hello.txt.asc');
      let dec = gpgDecryptFile(join(dlDir, arm.name), P, nextLabel('gpg-hello-armor'));
      eq('GnuPG decrypts browser stored armor', sha(dec.plain), sha(readFileSync(join(fixtureDir, 'hello.txt'))));
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('OpenPGP file binary filename', bin.name, 'hello.txt.pgp');
      dec = gpgDecryptFile(join(dlDir, bin.name), P, nextLabel('gpg-hello-bin'));
      eq('GnuPG decrypts browser stored binary', sha(dec.plain), sha(readFileSync(join(fixtureDir, 'hello.txt'))));
    }
    {
      // Empty file.
      await openPgpPage(page);
      await setPass(page, P);
      await page.setFileInput('#cf-enc-file-input', [join(fixtureDir, 'empty.bin')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('empty.bin')");
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted empty OpenPGP file', res.errorHidden && res.statusTone === 'ok' && res.status === 'Encrypted 0 bytes', res.status + ' ' + res.error);
      ok('empty OpenPGP metadata', res.meta.includes('Plaintext: 0 bytes') && res.meta.includes('Cipher: AES-256'), res.meta);
      let arm = await downloadByButton(page, 'cf-enc-dl-armor-btn');
      eq('empty OpenPGP armor name', arm.name, 'empty.bin.asc');
      let dec = gpgDecryptFile(join(dlDir, arm.name), P, nextLabel('gpg-empty-armor'));
      eq('GnuPG decrypts empty browser armor', dec.plain.length, 0);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('empty OpenPGP binary name', bin.name, 'empty.bin.pgp');
      dec = gpgDecryptFile(join(dlDir, bin.name), P, nextLabel('gpg-empty-bin'));
      eq('GnuPG decrypts empty browser binary', dec.plain.length, 0);
      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN PGP MESSAGE-----')");
      res = await clickDecryptAndWait(page);
      ok('empty OpenPGP handoff decrypts', res.errorHidden && res.statusTone === 'ok' && res.status === 'Verified & decrypted 0 bytes', res.status + ' ' + res.error);
      ok('empty OpenPGP preview marker', res.preview.includes('empty'), res.preview);
      eq('empty OpenPGP copy disabled', res.copyDisabled, true);
      const round = await downloadByButton(page, 'cf-download-btn');
      eq('empty OpenPGP decrypted name', round.name, 'empty.bin');
      eq('empty OpenPGP decrypted length', round.bytes.length, 0);
    }
    {
      // Multi-megabyte file.
      await openPgpPage(page);
      await setPass(page, P);
      await page.setFileInput('#cf-enc-file-input', [join(fixtureDir, 'multi-2.5m.bin')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('multi-2.5m.bin')", 30000);
      const res = await clickEncryptAndWait(page, 240000);
      ok('browser encrypted OpenPGP 2.5 MiB file', res.errorHidden && res.statusTone === 'ok' && res.status === `Encrypted ${fmt(2621440)} bytes`, res.status + ' ' + res.error);
      ok('OpenPGP large metadata', res.meta.includes(`Plaintext: ${fmt(2621440)} bytes`) && res.meta.includes('Cipher: AES-256'), res.meta);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('large OpenPGP binary name', bin.name, 'multi-2.5m.bin.pgp');
      const dec = gpgDecryptFile(join(dlDir, bin.name), P, nextLabel('gpg-large'));
      eq('GnuPG decrypts large browser binary sha256', sha(dec.plain), sha(readFileSync(join(fixtureDir, 'multi-2.5m.bin'))));
    }

    group('OpenPGP generated passphrase and invalid-passphrase handling');
    {
      await openPgpPage(page);
      await page.evaluate("document.getElementById('cf-gen-key-btn').click(); true");
      const gen = await page.evaluate("({v:document.getElementById('cf-secret-input').value, tone:document.getElementById('cf-secret-hint').dataset.tone, hint:document.getElementById('cf-secret-hint').textContent})");
      eq('generated OpenPGP passphrase valid hint', gen.tone, 'ok');
      ok('generated passphrase grouped Base32', gen.v.split('-').length === 13 && gen.v.replace(/-/g, '').length === 52, gen.v);
      await setTextarea(page, 'cf-enc-plaintext-input', 'generated symmetric passphrase plaintext');
      let res = await clickEncryptAndWait(page);
      ok('OpenPGP encrypt with generated passphrase', res.errorHidden && res.statusTone === 'ok', res.status + ' ' + res.error);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      const dec = gpgDecryptFile(join(dlDir, bin.name), gen.v, nextLabel('gpg-generated'));
      eq('GnuPG decrypts with generated passphrase', dec.plain.toString('utf8'), 'generated symmetric passphrase plaintext');
      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN PGP MESSAGE-----')");
      res = await clickDecryptAndWait(page);
      ok('generated-passphrase handoff decrypts', res.errorHidden && res.statusTone === 'ok', res.error);

      await openPgpPage(page);
      await setTextarea(page, 'cf-enc-plaintext-input', 'no passphrase');
      res = await clickEncryptAndWait(page);
      ok('OpenPGP encrypt without passphrase errors', !res.errorHidden && /Invalid passphrase/i.test(res.error), res.error);
      eq('OpenPGP no-passphrase output disabled', res.dlArmorDisabled && res.dlBinDisabled, true);
    }

    group('Format switch clears results and restores Cipherforge UI');
    {
      await openPgpPage(page);
      await setPass(page, P);
      await setTextarea(page, 'cf-armor-input', readFileSync(join(pgpDir, 'hello.txt.asc'), 'utf8'));
      let res = await clickDecryptAndWait(page);
      ok('OpenPGP result present before switch', res.errorHidden && res.statusTone === 'ok');
      await switchFormat(page, 'cipherforge');
      const after = await page.evaluate(`({
        pressed: document.getElementById('cf-format-cipherforge').getAttribute('aria-pressed'),
        keyTitle: document.getElementById('cf-key-title-text').textContent,
        decrypt: document.getElementById('cf-decrypt-btn').textContent,
        encrypt: document.getElementById('cf-encrypt-btn').textContent,
        cfChecklistHidden: document.getElementById('cf-checklist').hidden,
        pgpChecklistHidden: document.getElementById('pgp-checklist').hidden,
        previewPlaceholder: document.getElementById('cf-plaintext-out').dataset.placeholder,
        downloadDisabled: document.getElementById('cf-download-btn').disabled,
        errorHidden: document.getElementById('cf-error-box').hidden,
        formatControlsGone: !document.getElementById('cf-secret-format-controls'),
        hint: document.getElementById('cf-secret-hint').textContent,
        hintTone: document.getElementById('cf-secret-hint').dataset.tone,
      })`);
      ok('switching back restores Cipherforge labels', after.pressed === 'true' && after.keyTitle === 'Secret key' && after.decrypt === 'Verify & decrypt Cipherforge' && after.encrypt === 'Encrypt with Cipherforge');
      eq('switch restores Cipherforge checklist', after.cfChecklistHidden, false);
      eq('switch hides OpenPGP checklist', after.pgpChecklistHidden, true);
      eq('switch wipes old decrypted preview', after.previewPlaceholder, 'true');
      eq('switch disables download', after.downloadDisabled, true);
      eq('switch clears error', after.errorHidden, true);
      ok('Base32/hex controls stay removed after switching back', after.formatControlsGone === true);
      eq('old passphrase is invalid Cipherforge secret', after.hintTone, 'error');
    }

    group('Final OpenPGP page health (CSP, console, network, exceptions)');
    const health = await page.evaluate(`({resources: performance.getEntriesByType('resource').map(e => e.name), styleAttrs: document.querySelectorAll('[style]').length, scripts: document.querySelectorAll('script').length})`);
    eq('no fetched resources', health.resources.length, 0);
    eq('no style attributes', health.styleAttrs, 0);
    const external = page.events.filter((e) => e.method === 'Network.requestWillBeSent').map((e) => e.params.request.url).filter((u) => !u.startsWith('file:') && !u.startsWith('blob:') && !u.startsWith('data:'));
    ok('no external network requests', external.length === 0, JSON.stringify([...new Set(external)]));
    const logErrors = page.events.filter((e) => e.method === 'Log.entryAdded' && e.params.entry.level === 'error').map((e) => e.params.entry.text);
    ok('no browser log errors (including CSP)', logErrors.length === 0, JSON.stringify(logErrors.slice(0, 5)));
    const exceptions = page.events.filter((e) => e.method === 'Runtime.exceptionThrown');
    ok('no uncaught exceptions', exceptions.length === 0, exceptions.slice(0, 2).map((e) => e.params.exceptionDetails.text).join('; '));
  } finally {
    if (page) await page.close();
    spawnSync(gpgconf, mapArgs(['--homedir', gpgHome, '--kill', 'all']), { encoding: 'utf8', env: gpgEnv });
    try { rmSync(gpgHome, { recursive: true, force: true }); } catch (_) {}
  }
  const failed = results.filter((r) => !r.pass);
  console.log('\n==============================');
  console.log(`TOTAL ${results.length} checks, ${failed.length} failed`);
  if (failed.length) { for (const f of failed) console.log('FAILED:', f.group, '::', f.name, '::', f.detail); process.exit(1); }
})().catch((e) => { console.error('\nTEST RUN ABORTED:', e && e.stack ? e.stack : e); process.exit(1); });
