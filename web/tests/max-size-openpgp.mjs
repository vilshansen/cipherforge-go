import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';
import { GPG_PATH, GPG_CONF_PATH } from './tools.mjs';

const dir = resolve('.build/web-prod/pgpmaxtest');
rmSync(dir, { recursive: true, force: true });
mkdirSync(dir, { recursive: true });
const dlDir = join(dir, 'downloads'); mkdirSync(dlDir, { recursive: true });
const gpg = GPG_PATH;
const gpgconf = GPG_CONF_PATH;
if (!gpg || !gpgconf) throw new Error('GnuPG not found. Set GPG_PATH and GPG_CONF_PATH.');
const home = mkdtempSync(join(tmpdir(), 'cfo-gpg-max-'));
const msys = (p) => '/c/' + resolve(p).replace(/\\/g, '/').slice(3);
const env = { ...process.env, GNUPGHOME: msys(home) };
const P = JSON.parse(readFileSync(resolve('.build/web-prod/pgp-fixtures/manifest.json'), 'utf8')).passphrase;
const max = 64 * 1024 * 1024;
let plainPath = resolve('.build/web-prod/maxtest/max64.bin');
if (!existsSync(plainPath)) { plainPath = join(dir, 'max64.bin'); writeFileSync(plainPath, randomBytes(max)); }
const plainSha = createHash('sha256').update(readFileSync(plainPath)).digest('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const page = await openPage(pageUrl, { downloadDir: dlDir, width: 1280, height: 1100 });
function gpgDecrypt(cipherPath, pass, label) {
  const out = join(dir, label + '.bin');
  const args = ['--homedir', home, '--batch', '--yes', '--no-tty', '--pinentry-mode', 'loopback', '--passphrase', pass, '--decrypt', '--output', out, cipherPath];
  const mapped = args.map((a) => /^[A-Za-z]:[\\/]/.test(a) ? msys(a) : a);
  const r = spawnSync(gpg, mapped, { encoding: 'utf8', env, maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) throw new Error('gpg decrypt failed: ' + r.stderr);
  return readFileSync(out);
}
async function getDownload(buttonId) {
  for (const f of readdirSync(dlDir)) rmSync(join(dlDir, f), { force: true });
  await page.evaluate(`document.getElementById(${JSON.stringify(buttonId)}).click(); true`);
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    const files = readdirSync(dlDir);
    const complete = files.filter((f) => !f.endsWith('.crdownload'));
    if (complete.length && !files.some((f) => f.endsWith('.crdownload'))) {
      const p = join(dlDir, complete[0]);
      const a = statSync(p).size; await sleep(120);
      if (statSync(p).size === a) return { name: complete[0], bytes: readFileSync(p) };
    }
    await sleep(100);
  }
  throw new Error('download timeout ' + buttonId);
}
try {
  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(150);
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(P)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await page.setFileInput('#cf-enc-file-input', [plainPath]);
  await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden", 30000);
  let t = Date.now();
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor(`(() => { const b=document.getElementById('cf-encrypt-btn'); return !b.disabled && (document.getElementById('cf-enc-status').textContent.startsWith('Encrypted') || !document.getElementById('cf-enc-error-box').hidden); })()`, 600000);
  let res = await page.evaluate("({status:document.getElementById('cf-enc-status').textContent, error:document.getElementById('cf-enc-error-box').textContent, meta:document.getElementById('cf-enc-meta').textContent, previewLen:document.getElementById('cf-enc-armor-out').textContent.length})");
  console.log('OpenPGP encrypt 64 MiB took', ((Date.now() - t) / 1000).toFixed(1), 's', JSON.stringify(res));
  if (!res.status.startsWith('Encrypted') || res.error) throw new Error('max OpenPGP encrypt failed');
  const bin = await getDownload('cf-enc-dl-bin-btn');
  console.log('downloaded', bin.name, bin.bytes.length);
  const gpgPlain = gpgDecrypt(join(dlDir, bin.name), P, 'gpg-dec');
  console.log('GPG decrypt 64 MiB equals:', sha(gpgPlain) === plainSha, gpgPlain.length);
  writeFileSync(join(dir, 'web-max64.pgp'), bin.bytes);

  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(120);
  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(150);
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(P)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await page.setFileInput('#cf-file-input', [join(dir, 'web-max64.pgp')]);
  await page.waitFor("!document.getElementById('cf-loaded-file-banner').hidden && document.getElementById('cf-loaded-file-info').textContent.includes('web-max64.pgp')", 30000);
  t = Date.now();
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor(`(() => { const b=document.getElementById('cf-decrypt-btn'); return !b.disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified') || !document.getElementById('cf-error-box').hidden); })()`, 600000);
  res = await page.evaluate("({status:document.getElementById('cf-overall-status').textContent,error:document.getElementById('cf-error-box').textContent,note:document.getElementById('cf-preview-note').textContent,meta:document.getElementById('pgp-meta-filesize').textContent})");
  console.log('browser OpenPGP decrypt 64 MiB took', ((Date.now() - t) / 1000).toFixed(1), 's', JSON.stringify(res));
  if (!res.status.startsWith('Verified') || res.error) throw new Error('max OpenPGP decrypt failed');
  const dec = await getDownload('cf-download-btn');
  console.log('browser decrypted', dec.name, dec.bytes.length, sha(dec.bytes) === plainSha ? 'MATCH' : 'MISMATCH');

  // Oversize rejection for OpenPGP file loading (plaintext and ciphertext).
  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(120);
  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(150);
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(P)}; el.dispatchEvent(new Event('input', { bubbles: true })); document.getElementById('cf-mode-encrypt').click(); return true; })()`);
  const overPath = join(dir, 'over64.bin'); writeFileSync(overPath, Buffer.alloc(max + 1));
  await page.setFileInput('#cf-enc-file-input', [overPath]);
  await page.waitFor("!document.getElementById('cf-enc-error-box').hidden", 15000);
  console.log('OpenPGP oversize encrypt rejection:', await page.evaluate("document.getElementById('cf-enc-error-box').textContent"));
  await page.evaluate("document.getElementById('cf-mode-decrypt').click(); true");
  // The browser ciphertext cap is CF_MAX_PLAINTEXT_BYTES + 64 KiB for age
  // overhead, so use a clearly larger file to test the load-time rejection.
  const overCipher = join(dir, 'over64.pgp'); writeFileSync(overCipher, Buffer.alloc(68 * 1024 * 1024));
  await page.setFileInput('#cf-file-input', [overCipher]);
  await page.waitFor("!document.getElementById('cf-error-box').hidden", 15000);
  console.log('OpenPGP oversize decrypt rejection:', await page.evaluate("document.getElementById('cf-error-box').textContent"));
} finally {
  await page.close();
  spawnSync(gpgconf, ['--homedir', msys(home), '--kill', 'all'], { env });
  try { rmSync(home, { recursive: true, force: true }); } catch (_) {}
}
