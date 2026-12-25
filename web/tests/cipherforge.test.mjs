import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const cfo = resolve('.build/web-prod/cfo.exe');
const fixtureDir = resolve('.build/web-prod/fixtures');
const testOut = resolve('.build/web-prod/test-out');
const tamperDir = resolve('.build/web-prod/tampered');
const dlDir = resolve('.build/web-prod/downloads-test');
const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const manifest = JSON.parse(readFileSync(join(fixtureDir, 'manifest.json'), 'utf8'));
const fixture = (name) => join(fixtureDir, name);
const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');

const results = [];
let currentGroup = '';
function group(name) {
  currentGroup = name;
  console.log('\n== ' + name + ' ==');
}
function ok(name, cond, detail) {
  results.push({ group: currentGroup, name, pass: !!cond, detail });
  console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : ''));
  if (!cond) throw new Error('Check failed: ' + name + (detail ? ' — ' + detail : ''));
}
function eq(name, got, want) {
  ok(name, got === want, got === want ? '' : `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`);
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32ToHex(display) {
  const s = display.replace(/[\s-]+/g, '').replace(/=+$/, '').toUpperCase();
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('bad base32 in test helper');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(out).toString('hex');
}

function makeTamperedFiles() {
  rmSync(tamperDir, { recursive: true, force: true });
  mkdirSync(tamperDir, { recursive: true });
  const orig = readFileSync(fixture('hello.txt.cfo'));
  const write = (name, bytes) => writeFileSync(join(tamperDir, name), bytes);
  let b;

  b = Buffer.from(orig); b[35 + 8 + 1] ^= 0x01; write('tamper-payload.cfo', b);
  b = Buffer.from(orig); b[20] ^= 0x01; write('tamper-header-salt.cfo', b);
  b = Buffer.from(orig); b[orig.length - 64 + 2] ^= 0x01; write('tamper-trailer-hmac.cfo', b);
  b = Buffer.from(orig); b[orig.length - 32 + 5] ^= 0x01; write('tamper-commit.cfo', b);

  const extra = Buffer.alloc(orig.length + 1);
  orig.copy(extra, 0, 0, orig.length - 72);
  extra[orig.length - 72] = 0x42;
  orig.copy(extra, orig.length - 71, orig.length - 72);
  write('extra-payload-byte.cfo', extra);

  b = Buffer.from(orig); b.writeUInt32BE(8, 9); write('version8.cfo', b);
  b = Buffer.from(orig); b[14] = 1; write('bad-flags.cfo', b);
  b = Buffer.from(orig); b[13] = 2; write('bad-suite.cfo', b);
  b = Buffer.from(orig); b[0] ^= 0x01; write('bad-magic.cfo', b);
  write('truncated.cfo', orig.subarray(0, orig.length - 1));
}

function goDecryptCipher(cipherPath, secretPath, armored, label) {
  const outDir = join(testOut, label);
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  const out = join(outDir, 'plain.bin');
  const args = ['-d', cipherPath, '-q', '-f', ...(armored ? ['-b'] : []), '-s', secretPath, '-o', out];
  const r = spawnSync(cfo, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) throw new Error(`Go CLI decrypt failed (${r.status}) for ${label}: ${r.stderr} ${r.stdout}`);
  return readFileSync(out);
}

let labelCounter = 0;
function nextLabel(prefix) { return prefix + '-' + (++labelCounter); }

function clearDownloads() {
  rmSync(dlDir, { recursive: true, force: true });
  mkdirSync(dlDir, { recursive: true });
}

async function downloadByButton(page, buttonId) {
  clearDownloads();
  await page.evaluate(`document.getElementById(${JSON.stringify(buttonId)}).click(); true`);
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    const files = readdirSync(dlDir);
    const pending = files.some((f) => f.endsWith('.crdownload'));
    const complete = files.filter((f) => !f.endsWith('.crdownload'));
    if (!pending && complete.length > 0) {
      const name = complete[0];
      const size = statSync(join(dlDir, name)).size;
      await sleep(60);
      if (statSync(join(dlDir, name)).size === size) return { name, bytes: readFileSync(join(dlDir, name)) };
    }
    await sleep(40);
  }
  throw new Error('Download did not finish for button ' + buttonId + ': ' + JSON.stringify(readdirSync(dlDir)));
}

async function reload(page) {
  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint') && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(120);
  await page.evaluate("document.getElementById('cf-mode-decrypt').click(); true");
}

async function setSecret(page, text) {
  await page.evaluate(`(() => {
    const el = document.getElementById('cf-secret-input');
    el.value = ${JSON.stringify(text)};
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
}

async function setTextarea(page, id, text) {
  await page.evaluate(`(() => {
    const el = document.getElementById(${JSON.stringify(id)});
    el.value = ${JSON.stringify(text)};
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`);
}

async function decryptResult(page) {
  return await page.evaluate(`(() => {
    const badge = {};
    for (const li of document.querySelectorAll('#cf-checklist li')) {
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
        salt: document.getElementById('cf-meta-salt').textContent,
        nonce: document.getElementById('cf-meta-nonce').textContent,
        segments: document.getElementById('cf-meta-segments').textContent,
        filesize: document.getElementById('cf-meta-filesize').textContent,
        ptsize: document.getElementById('cf-meta-ptsize').textContent,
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

async function clickDecryptAndWait(page, timeout = 90000) {
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor(`(() => {
    const btn = document.getElementById('cf-decrypt-btn');
    const err = document.getElementById('cf-error-box');
    const s = document.getElementById('cf-overall-status').textContent;
    return !btn.disabled && (!err.hidden || s.startsWith('Verified'));
  })()`, timeout);
  await sleep(30);
  return await decryptResult(page);
}

async function clickEncryptAndWait(page, timeout = 90000) {
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor(`(() => {
    const btn = document.getElementById('cf-encrypt-btn');
    const err = document.getElementById('cf-enc-error-box');
    const s = document.getElementById('cf-enc-status').textContent;
    return !btn.disabled && (!err.hidden || s.startsWith('Encrypted'));
  })()`, timeout);
  await sleep(30);
  return await encryptResult(page);
}

async function loadDecryptFile(page, path) {
  const name = basename(path);
  const armored = /\.asc$/i.test(path);
  if (armored) {
    const len = readFileSync(path, 'utf8').length;
    await page.setFileInput('#cf-file-input', [path]);
    await page.waitFor(`(() => { const ta = document.getElementById('cf-armor-input'); return !ta.hidden && ta.value.length === ${len}; })()`, 30000);
  } else {
    await page.setFileInput('#cf-file-input', [path]);
    await page.waitFor(`(() => { const b = document.getElementById('cf-loaded-file-banner'); const e = document.getElementById('cf-error-box'); return !e.hidden || (!b.hidden && document.getElementById('cf-loaded-file-info').textContent.includes(${JSON.stringify(name)})); })()`, 30000);
  }
}

async function testGoFixture(page, tag, entry) {
  await reload(page);
  const secret = readFileSync(fixture(entry.secret), 'utf8').trim();
  await setSecret(page, secret);
  const hint = await page.evaluate("({t:document.getElementById('cf-secret-hint').dataset.tone, s:document.getElementById('cf-secret-hint').textContent})");
  if (hint.t !== 'ok') throw new Error(`secret hint not ok for ${tag}: ${JSON.stringify(hint)}`);
  const path = fixture(entry.ciphertext);
  await loadDecryptFile(page, path);
  const res = await clickDecryptAndWait(page, 90000);
  ok(`Go→browser decrypt ${tag}: success`, res.errorHidden && res.statusTone === 'ok' && res.status === `Verified & decrypted ${fmt(entry.plaintextSize)} bytes`, res.status + ' ' + res.error);
  eq(`Go→browser decrypt ${tag}: armor badge`, res.badges.armor.status, entry.armor ? 'pass' : 'skip');
  for (const step of ['header', 'hkdf', 'trailer', 'commit', 'segments']) eq(`Go→browser decrypt ${tag}: ${step}`, res.badges[step].status, 'pass');
  const binarySize = entry.armor ? manifest[tag.slice(0, -'.asc'.length)].ciphertextSize : entry.ciphertextSize;
  eq(`Go→browser decrypt ${tag}: filesize meta`, res.meta.filesize, fmt(binarySize) + ' bytes');
  eq(`Go→browser decrypt ${tag}: plaintext length meta`, res.meta.ptsize, fmt(entry.plaintextSize) + ' bytes');
  eq(`Go→browser decrypt ${tag}: download enabled`, res.downloadDisabled, false);
  eq(`Go→browser decrypt ${tag}: preview not placeholder`, res.previewPlaceholder, 'false');
  const dl = await downloadByButton(page, 'cf-download-btn');
  const expectedName = tag.replace(/(?:\.cfo)?(?:\.asc)?$/, '').replace(/\.cfo$/, '');
  eq(`Go→browser decrypt ${tag}: download name`, dl.name, expectedName);
  eq(`Go→browser decrypt ${tag}: plaintext sha256`, sha(dl.bytes), entry.sha256);
  eq(`Go→browser decrypt ${tag}: plaintext size`, dl.bytes.length, entry.plaintextSize);
}

(async () => {
  rmSync(testOut, { recursive: true, force: true });
  mkdirSync(testOut, { recursive: true });
  makeTamperedFiles();
  clearDownloads();

  const page = await openPage(pageUrl, { downloadDir: dlDir, width: 1280, height: 1100 });
  try {
    group('Initial load, CSP, accessibility basics, zero external requests');
    const init = await page.evaluate(`(() => {
      const ids = [...document.querySelectorAll('[id]')].map((e) => e.id);
      const dups = ids.filter((id, i) => ids.indexOf(id) !== i);
      const controls = [...document.querySelectorAll('input:not([type=hidden]), textarea')];
      const unlabeled = controls.filter((el) => !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby') && !(el.id && document.querySelector('label[for="' + el.id + '"]'))).map((el) => el.id || el.outerHTML.slice(0, 40));
      return {
        title: document.title,
        hint: document.getElementById('cf-secret-hint').textContent,
        warningHidden: document.getElementById('crypto-warning').hidden,
        styleAttrs: document.querySelectorAll('[style]').length,
        badButtons: [...document.querySelectorAll('button')].filter((b) => b.getAttribute('type') !== 'button').length,
        duplicateIds: dups,
        unlabeled,
        cardBg: getComputedStyle(document.querySelector('.card')).backgroundColor,
        resources: performance.getEntriesByType('resource').map((e) => e.name),
        scriptCount: document.querySelectorAll('script').length,
        links: [...document.querySelectorAll('link')].map((l) => l.rel + ':' + l.href.slice(0, 40)),
      };
    })()`);
  eq('title', init.title, 'Cipherforge Multi-Format Encryptor');
    ok('Web Crypto available + warning hidden', init.warningHidden === true);
    eq('style attributes zero (CSP-strict)', init.styleAttrs, 0);
    eq('all buttons type=button', init.badButtons, 0);
    ok('no duplicate ids', init.duplicateIds.length === 0, JSON.stringify(init.duplicateIds));
    ok('all inputs/textarea have labels', init.unlabeled.length === 0, JSON.stringify(init.unlabeled));
    ok('external CSS absent; style got applied', init.cardBg === 'rgb(17, 28, 45)', init.cardBg);
    ok('no fetched resources', init.resources.length === 0, JSON.stringify(init.resources));
    eq('three inline scripts (two vendors + app)', init.scriptCount, 3);

    group('Go CLI → browser: every fixture (raw + armored)');
    for (const [tag, entry] of Object.entries(manifest)) {
      await testGoFixture(page, tag, entry);
    }

    group('Armor/secret input variants');
    {
      const entry = manifest['hello.txt.asc'];
      await reload(page);
      const secret = readFileSync(fixture(entry.secret), 'utf8').trim();
      const armorText = readFileSync(fixture(entry.ciphertext), 'utf8');
      await setSecret(page, secret);
      await setTextarea(page, 'cf-armor-input', armorText);
      let res = await clickDecryptAndWait(page);
      ok('pasted Go armor decrypts', res.errorHidden && res.statusTone === 'ok', res.error);
      eq('pasted Go armor: CRC badge pass', res.badges.armor.status, 'pass');
      let dl = await downloadByButton(page, 'cf-download-btn');
      eq('pasted Go armor: default download name', dl.name, 'decrypted_output.bin');
      eq('pasted Go armor: bytes', sha(dl.bytes), entry.sha256);

      const noCrc = armorText.replace(/\n=[A-Za-z0-9+/]{4}\n-----END/, '\n-----END');
      if (noCrc === armorText) throw new Error('test setup: checksum line not found');
      await setTextarea(page, 'cf-armor-input', noCrc);
      res = await clickDecryptAndWait(page);
      ok('armor without CRC decrypts', res.errorHidden && res.statusTone === 'ok', res.error);
      eq('armor without CRC: badge warns', res.badges.armor.status, 'warn');
      ok('armor without CRC: label mentions no CRC', /NO CRC/i.test(res.badges.armor.label), res.badges.armor.label);

      const lines = armorText.split('\n');
      const bodyIdx = lines.findIndex((l, i) => i > 3 && /^[A-Za-z0-9+/]{20,}/.test(l));
      lines[bodyIdx] = (lines[bodyIdx][0] === 'A' ? 'B' : 'A') + lines[bodyIdx].slice(1);
      await setTextarea(page, 'cf-armor-input', lines.join('\n'));
      res = await clickDecryptAndWait(page);
      ok('CRC mismatch rejected', !res.errorHidden && /CRC-24 checksum mismatch/i.test(res.error), res.error);
      eq('CRC mismatch: armor badge fail', res.badges.armor.status, 'fail');
      eq('CRC mismatch: header stays idle', res.badges.header.status, 'idle');
      eq('CRC mismatch: download disabled', res.downloadDisabled, true);
      ok('CRC mismatch: no plaintext in preview', res.previewPlaceholder === 'true' && !res.preview.includes('Hello'));

      await setTextarea(page, 'cf-armor-input', armorText);
      const cleanB32 = secret.replace(/-/g, '').toLowerCase() + '====';
      await setSecret(page, cleanB32);
      const hint = await page.evaluate("({t:document.getElementById('cf-secret-hint').dataset.tone, s:document.getElementById('cf-secret-hint').textContent})");
      eq('lowercase padded Base32 hint', hint.t, 'ok');
      res = await clickDecryptAndWait(page);
      ok('lowercase padded Base32 decrypts', res.errorHidden && res.statusTone === 'ok', res.error);

      await reload(page);
      const trailing = secret.replace(/-/g, '');
      const last = trailing[trailing.length - 1];
      const repl = last === 'A' ? 'B' : (last === 'Q' ? 'R' : null);
      if (repl) {
        await setSecret(page, trailing.slice(0, -1) + repl);
        const h = await page.evaluate("({t:document.getElementById('cf-secret-hint').dataset.tone, s:document.getElementById('cf-secret-hint').textContent})");
        eq('non-canonical Base32 hint tone', h.t, 'error');
        ok('non-canonical Base32 message', /trailing bits/i.test(h.s), h.s);
      }
    }

    group('Browser → Go CLI: encryption, armor, boundaries, decryptor handoff');
    {
      await reload(page);
      await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
      const panel = await page.evaluate("({dec:document.getElementById('cf-decrypt-panel').hidden, enc:document.getElementById('cf-encrypt-panel').hidden, p:document.getElementById('cf-mode-encrypt').getAttribute('aria-pressed')})");
      ok('encrypt panel shown', panel.dec === true && panel.enc === false && panel.p === 'true');

      const secret = readFileSync(fixture('hello.txt.secret.txt'), 'utf8').trim();
      await setSecret(page, secret);
      await page.setFileInput('#cf-enc-file-input', [fixture('hello.txt')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('hello.txt')");
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted hello.txt file', res.errorHidden && res.statusTone === 'ok' && res.status === 'Encrypted 60 bytes', res.status + ' ' + res.error);
      ok('encrypt metadata mentions 1 segment', res.meta.includes('Segments: 1') && res.meta.includes('Plaintext: 60 bytes'), res.meta);
      eq('encrypt output buttons enabled', res.dlArmorDisabled || res.dlBinDisabled || res.sendDisabled || res.copyDisabled, false);
      let bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('binary download filename', bin.name, 'hello.txt.cfo');
      eq('browser binary ciphertext length', bin.bytes.length, 191);
      ok('browser .cfo starts with C1PHRF0RGE', bin.bytes.subarray(0, 9).toString('hex') === 'c15048524630524745');
      eq('browser .cfo version is 9', bin.bytes.readUInt32BE(9), 9);
      let binPath = join(testOut, 'browser-hello.cfo');
      writeFileSync(binPath, bin.bytes);
      let goPlain = goDecryptCipher(binPath, fixture('hello.txt.secret.txt'), false, nextLabel('go-hello-bin'));
      eq('Go CLI decrypts browser binary output', sha(goPlain), manifest['hello.txt'].sha256);

      let arm = await downloadByButton(page, 'cf-enc-dl-armor-btn');
      eq('armor download filename', arm.name, 'hello.txt.cfo.asc');
      const armText = arm.bytes.toString('utf8');
      ok('browser armor markers', armText.startsWith('-----BEGIN CIPHERFORGE MESSAGE-----\n') && armText.trimEnd().endsWith('-----END CIPHERFORGE MESSAGE-----'));
      ok('browser armor header emitter', armText.includes('Version: Cipherforge (web)'));
      ok('browser armor wraps at 68 cols', armText.split('\n').filter((l) => /^[A-Za-z0-9+/]+=*$/.test(l)).every((l) => l.length <= 68));
      let armPath = join(testOut, 'browser-hello.cfo.asc');
      writeFileSync(armPath, arm.bytes);
      goPlain = goDecryptCipher(armPath, fixture('hello.txt.secret.txt'), true, nextLabel('go-hello-armor'));
      eq('Go CLI decrypts browser armored output', sha(goPlain), manifest['hello.txt'].sha256);

      const previewShows = await page.evaluate("document.getElementById('cf-enc-armor-out').textContent.startsWith('-----BEGIN CIPHERFORGE MESSAGE-----')");
      ok('armor preview populated in DOM', previewShows);

      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN CIPHERFORGE MESSAGE-----')");
      res = await clickDecryptAndWait(page);
      ok('handoff to decryptor succeeds', res.errorHidden && res.statusTone === 'ok', res.error);
      const round = await downloadByButton(page, 'cf-download-btn');
      eq('handoff download filename', round.name, 'hello.txt');
      eq('handoff plaintext bytes', sha(round.bytes), manifest['hello.txt'].sha256);
    }
    {
      await reload(page);
      await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
      const secret = readFileSync(fixture('empty.bin.secret.txt'), 'utf8').trim();
      await setSecret(page, secret);
      const text = 'Web text input: café — ✓ 🚀\nsecond line\twith tab\n';
      const bytes = Buffer.from(text, 'utf8');
      await setTextarea(page, 'cf-enc-plaintext-input', text);
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted textarea text', res.errorHidden && res.statusTone === 'ok' && res.status === `Encrypted ${fmt(bytes.length)} bytes`, res.status + ' ' + res.error);
      ok('textarea encryption metadata', res.meta.includes(`Plaintext: ${fmt(bytes.length)} bytes`) && res.meta.includes('Segments: 1'), res.meta);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('textarea encryption filename', bin.name, 'message.txt.cfo');
      const p = join(testOut, 'browser-text.cfo'); writeFileSync(p, bin.bytes);
      const goPlain = goDecryptCipher(p, fixture('empty.bin.secret.txt'), false, nextLabel('go-text'));
      ok('Go CLI decrypts browser textarea ciphertext', Buffer.compare(goPlain, bytes) === 0, `${goPlain.length} vs ${bytes.length}`);
    }
    {
      await reload(page);
      await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
      const secret = readFileSync(fixture('empty.bin.secret.txt'), 'utf8').trim();
      await setSecret(page, secret);
      await page.setFileInput('#cf-enc-file-input', [fixture('empty.bin')]);
      await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('empty.bin')");
      let res = await clickEncryptAndWait(page);
      ok('browser encrypted empty file', res.errorHidden && res.statusTone === 'ok' && res.status === 'Encrypted 0 bytes', res.status + ' ' + res.error);
      ok('empty-file metadata says 0 segments', res.meta.includes('Segments: 0') && res.meta.includes('Plaintext: 0 bytes'), res.meta);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq('empty-file ciphertext length', bin.bytes.length, 107);
      eq('empty-file download name', bin.name, 'empty.bin.cfo');
      const p = join(testOut, 'browser-empty.cfo'); writeFileSync(p, bin.bytes);
      const goPlain = goDecryptCipher(p, fixture('empty.bin.secret.txt'), false, nextLabel('go-empty'));
      eq('Go CLI decrypts browser empty ciphertext', goPlain.length, 0);
      await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
      await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false");
      res = await clickDecryptAndWait(page);
      ok('empty handoff decrypts', res.errorHidden && res.statusTone === 'ok' && res.status === 'Verified & decrypted 0 bytes', res.status + ' ' + res.error);
      ok('empty preview note', res.preview.includes('empty'), res.preview);
      eq('empty copy disabled', res.copyDisabled, true);
      const dl = await downloadByButton(page, 'cf-download-btn');
      eq('empty decrypted download name', dl.name, 'empty.bin');
      eq('empty decrypted download length', dl.bytes.length, 0);
    }
    for (const [fileName, expectedSegments] of [['exact-1m.bin', '1'], ['over-1m.bin', '2'], ['multi-2.5m.bin', '3']]) {
      await reload(page);
      await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
      const secret = readFileSync(fixture('multi-2.5m.bin.secret.txt'), 'utf8').trim();
      await setSecret(page, secret);
      await page.setFileInput('#cf-enc-file-input', [fixture(fileName)]);
      await page.waitFor(`!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes(${JSON.stringify(fileName)})`, 30000);
      const res = await clickEncryptAndWait(page, 120000);
      ok(`encrypt ${fileName}`, res.errorHidden && res.statusTone === 'ok', res.status + ' ' + res.error);
      ok(`${fileName}: segment count ${expectedSegments}`, res.meta.includes(`Segments: ${expectedSegments} `), res.meta);
      const bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      eq(`${fileName}: output name`, bin.name, fileName + '.cfo');
      const p = join(testOut, `browser-${fileName}.cfo`); writeFileSync(p, bin.bytes);
      const goPlain = goDecryptCipher(p, fixture('multi-2.5m.bin.secret.txt'), false, nextLabel('go-' + fileName));
      eq(`${fileName}: Go CLI decrypted sha256`, sha(goPlain), sha(readFileSync(fixture(fileName))));
      const hiddenAfter = await page.evaluate("document.getElementById('cf-encrypt-progress').hidden");
      eq(`${fileName}: progress hidden after finish`, hiddenAfter, true);
    }
    {
      await reload(page);
      await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
      await page.evaluate("document.getElementById('cf-gen-key-btn').click(); true");
      const gen = await page.evaluate("({v:document.getElementById('cf-secret-input').value, t:document.getElementById('cf-secret-hint').dataset.tone, s:document.getElementById('cf-secret-hint').textContent})");
      eq('generated key hint valid', gen.t, 'ok');
      ok('generated key looks grouped Base32 (13 groups)', gen.v.split('-').length === 13 && gen.v.replace(/-/g, '').length === 52, gen.v);
      const genSecretFile = join(testOut, 'generated.secret.txt'); writeFileSync(genSecretFile, gen.v + '\n');
      await setTextarea(page, 'cf-enc-plaintext-input', 'generated key plaintext');
      let res = await clickEncryptAndWait(page);
      ok('encrypt with generated key succeeds', res.errorHidden && res.statusTone === 'ok', res.status + ' ' + res.error);
      let bin = await downloadByButton(page, 'cf-enc-dl-bin-btn');
      let p = join(testOut, 'browser-generated-key.cfo'); writeFileSync(p, bin.bytes);
      let goPlain = goDecryptCipher(p, genSecretFile, false, nextLabel('go-generated'));
      eq('Go CLI decrypts generated-key output', goPlain.toString('utf8'), 'generated key plaintext');

      await reload(page);
      await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
      await setTextarea(page, 'cf-enc-plaintext-input', 'no key');
      res = await clickEncryptAndWait(page);
      ok('encrypt without secret shows error', !res.errorHidden && /Invalid secret/i.test(res.error), res.error);
      eq('encrypt without secret keeps output disabled', res.dlBinDisabled && res.dlArmorDisabled, true);
    }

    group('Tamper detection and failure state');
    {
      const secret = readFileSync(fixture('hello.txt.secret.txt'), 'utf8').trim();
      const wrongSecret = readFileSync(fixture('empty.bin.secret.txt'), 'utf8').trim();
      const cases = [
        ['wrong-secret', 'tamper-payload.cfo', wrongSecret, { armor: 'skip', header: 'pass', hkdf: 'pass', trailer: 'fail', commit: 'idle', segments: 'idle' }, /Trailer HMAC-SHA256 verification failed/i],
        ['tamper-payload', 'tamper-payload.cfo', secret, { armor: 'skip', header: 'pass', hkdf: 'pass', trailer: 'pass', commit: 'pass', segments: 'fail' }, /Segment 0 failed AES-256-GCM authentication/i],
        ['tamper-header-salt', 'tamper-header-salt.cfo', secret, { armor: 'skip', header: 'pass', hkdf: 'pass', trailer: 'fail', commit: 'idle', segments: 'idle' }, /Trailer HMAC-SHA256 verification failed/i],
        ['tamper-trailer-hmac', 'tamper-trailer-hmac.cfo', secret, { armor: 'skip', header: 'pass', hkdf: 'pass', trailer: 'fail', commit: 'idle', segments: 'idle' }, /Trailer HMAC-SHA256 verification failed/i],
        ['tamper-commit', 'tamper-commit.cfo', secret, { armor: 'skip', header: 'pass', hkdf: 'pass', trailer: 'pass', commit: 'fail', segments: 'idle' }, /Key commitment verification failed/i],
        ['extra-payload-byte', 'extra-payload-byte.cfo', secret, { armor: 'skip', header: 'pass', hkdf: 'pass', trailer: 'pass', commit: 'pass', segments: 'fail' }, /Unexpected trailing payload bytes/i],
        ['version8', 'version8.cfo', secret, { armor: 'skip', header: 'fail', hkdf: 'idle', trailer: 'idle', commit: 'idle', segments: 'idle' }, /Unsupported Cipherforge file version: got v8/i],
        ['bad-flags', 'bad-flags.cfo', secret, { armor: 'skip', header: 'fail', hkdf: 'idle', trailer: 'idle', commit: 'idle', segments: 'idle' }, /Invalid reserved flags byte/i],
        ['bad-suite', 'bad-suite.cfo', secret, { armor: 'skip', header: 'fail', hkdf: 'idle', trailer: 'idle', commit: 'idle', segments: 'idle' }, /Unsupported cipher suite/i],
        ['bad-magic', 'bad-magic.cfo', secret, { armor: 'skip', header: 'fail', hkdf: 'idle', trailer: 'idle', commit: 'idle', segments: 'idle' }, /Invalid magic bytes/i],
        ['truncated', 'truncated.cfo', secret, null, /./],
      ];
      for (const [name, file, key, badges, errorPattern] of cases) {
        await reload(page);
        await setSecret(page, key);
        await loadDecryptFile(page, join(tamperDir, file));
        const res = await clickDecryptAndWait(page);
        ok(`${name}: rejected with visible error`, !res.errorHidden && res.statusTone === 'error' && res.status === 'Verification failed', res.status + ' ' + res.error);
        ok(`${name}: error message`, errorPattern.test(res.error), res.error);
        if (badges) {
          for (const step of Object.keys(badges)) eq(`${name}: badge ${step}`, res.badges[step].status, badges[step]);
        }
        eq(`${name}: download disabled`, res.downloadDisabled, true);
        eq(`${name}: copy text disabled`, res.copyDisabled, true);
        ok(`${name}: preview contains no plaintext`, res.previewPlaceholder === 'true' && res.preview === 'Decrypted output will appear here after all verification checks pass.');
        eq(`${name}: progress hidden after fail`, res.progressHidden, true);
        if (name === 'tamper-payload') {
          clearDownloads();
          await page.evaluate("document.getElementById('cf-download-btn').click(); true");
          await sleep(350);
          eq('tampered payload: no download occurs', readdirSync(dlDir).length, 0);
        }
      }
      await reload(page);
      await setSecret(page, wrongSecret);
      await loadDecryptFile(page, fixture('hello.txt.cfo'));
      let res = await clickDecryptAndWait(page);
      ok('wrong secret first attempt rejected', !res.errorHidden);
      await setSecret(page, secret);
      res = await clickDecryptAndWait(page);
      ok('recovery after correcting secret', res.errorHidden && res.statusTone === 'ok', res.error);
    }

    group('Final page health (CSP, console, network, no exceptions)');
    const health = await page.evaluate(`(() => ({
      resources: performance.getEntriesByType('resource').map((e) => e.name),
      styleAttrs: document.querySelectorAll('[style]').length,
    }))()`);
    eq('no external resources loaded', health.resources.length, 0);
    const urls = page.events.filter((e) => e.method === 'Network.requestWillBeSent').map((e) => e.params.request.url);
    const external = urls.filter((u) => !u.startsWith('file:') && !u.startsWith('blob:') && !u.startsWith('data:'));
    ok('no http(s)/ws requests issued', external.length === 0, JSON.stringify([...new Set(external)]));
    const logErrors = page.events.filter((e) => e.method === 'Log.entryAdded' && e.params.entry.level === 'error').map((e) => e.params.entry.text);
    ok('no browser log errors (incl. CSP)', logErrors.length === 0, JSON.stringify(logErrors.slice(0, 5)));
    const exceptions = page.events.filter((e) => e.method === 'Runtime.exceptionThrown');
    ok('no uncaught exceptions', exceptions.length === 0, exceptions.slice(0, 2).map((e) => e.params.exceptionDetails.text).join('; '));
  } finally {
    await page.close();
  }

  const failed = results.filter((r) => !r.pass);
  console.log('\n==============================');
  console.log(`TOTAL ${results.length} checks, ${failed.length} failed`);
  if (failed.length) {
    for (const f of failed) console.log('FAILED:', f.group, '::', f.name, '::', f.detail);
    process.exit(1);
  }
})().catch((e) => {
  console.error('\nTEST RUN ABORTED:', e && e.stack ? e.stack : e);
  process.exit(1);
});
