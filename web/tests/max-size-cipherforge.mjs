import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const dir = resolve('.build/web-prod/maxtest');
rmSync(dir, { recursive: true, force: true });
mkdirSync(dir, { recursive: true });
const dlDir = join(dir, 'downloads');
mkdirSync(dlDir, { recursive: true });
const fixtureDir = resolve('.build/web-prod/fixtures');
const cfo = resolve('.build/web-prod/cfo.exe');
const secretPath = join(fixtureDir, 'multi-2.5m.bin.secret.txt');
const secret = readFileSync(secretPath, 'utf8').trim();
const max = 64 * 1024 * 1024;
const plain = randomBytes(max);
const plainPath = join(dir, 'max64.bin');
writeFileSync(plainPath, plain);
const sha = (b) => createHash('sha256').update(b).digest('hex');
const fmt = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const page = await openPage(pageUrl, { downloadDir: dlDir, width: 1280, height: 1100 });
async function getDownload(buttonId) {
  for (const f of readdirSync(dlDir)) rmSync(join(dlDir, f), { force: true });
  await page.evaluate(`document.getElementById(${JSON.stringify(buttonId)}).click(); true`);
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    const files = readdirSync(dlDir);
    const complete = files.filter((f) => !f.endsWith('.crdownload'));
    if (complete.length && !files.some((f) => f.endsWith('.crdownload'))) {
      const p = join(dlDir, complete[0]);
      const a = statSync(p).size; await sleep(100);
      if (statSync(p).size === a) return { name: complete[0], bytes: readFileSync(p) };
    }
    await sleep(80);
  }
  throw new Error('download timeout ' + buttonId);
}
try {
  console.log('plaintext sha', sha(plain));
  await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(secret)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await page.setFileInput('#cf-enc-file-input', [plainPath]);
  await page.waitFor("!document.getElementById('cf-enc-loaded-banner').hidden && document.getElementById('cf-enc-loaded-info').textContent.includes('max64.bin')", 30000);
  let t = Date.now();
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor(`(() => { const b=document.getElementById('cf-encrypt-btn'); return !b.disabled && (document.getElementById('cf-enc-status').textContent.startsWith('Encrypted') || !document.getElementById('cf-enc-error-box').hidden); })()`, 240000);
  let res = await page.evaluate("({status:document.getElementById('cf-enc-status').textContent, meta:document.getElementById('cf-enc-meta').textContent, error:document.getElementById('cf-enc-error-box').textContent, armorPreviewLen:document.getElementById('cf-enc-armor-out').textContent.length, armorBtn:document.getElementById('cf-enc-dl-armor-btn').disabled})");
  console.log('encrypt 64 MiB took', ((Date.now() - t) / 1000).toFixed(1), 's', JSON.stringify(res));
  if (!res.status.startsWith('Encrypted') || res.error) throw new Error('max encrypt failed');
  let bin = await getDownload('cf-enc-dl-bin-btn');
  console.log('browser ciphertext', bin.name, bin.bytes.length);
  writeFileSync(join(dir, 'browser-max64.cfo'), bin.bytes);
  const outPath = join(dir, 'go-decrypted.bin');
  const r = spawnSync(cfo, ['-d', join(dir, 'browser-max64.cfo'), '-q', '-f', '-s', secretPath, '-o', outPath], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('Go decrypt failed: ' + r.stderr);
  console.log('Go CLI decrypt of browser 64MiB:', sha(readFileSync(outPath)) === sha(plain) ? 'OK' : 'MISMATCH');

  // Browser decrypt of the same 64 MiB ciphertext.
  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(120);
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(secret)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  await page.setFileInput('#cf-file-input', [join(dir, 'browser-max64.cfo')]);
  await page.waitFor("!document.getElementById('cf-loaded-file-banner').hidden && document.getElementById('cf-loaded-file-info').textContent.includes('browser-max64.cfo')", 30000);
  t = Date.now();
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor(`(() => { const b=document.getElementById('cf-decrypt-btn'); return !b.disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified') || !document.getElementById('cf-error-box').hidden); })()`, 240000);
  res = await page.evaluate("({status:document.getElementById('cf-overall-status').textContent,error:document.getElementById('cf-error-box').textContent,note:document.getElementById('cf-preview-note').textContent,previewLen:document.getElementById('cf-plaintext-out').textContent.length})");
  console.log('browser decrypt 64 MiB took', ((Date.now() - t) / 1000).toFixed(1), 's', JSON.stringify(res));
  if (!res.status.startsWith('Verified') || res.error) throw new Error('max decrypt failed');
  const dec = await getDownload('cf-download-btn');
  console.log('browser decrypted', dec.name, dec.bytes.length, sha(dec.bytes) === sha(plain) ? 'OK' : 'MISMATCH');

  // Oversize files are rejected with a clear message, before reading them.
  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(120);
  await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(secret)}; el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
  const overPath = join(dir, 'over64.bin');
  writeFileSync(overPath, Buffer.alloc(max + 1));
  await page.setFileInput('#cf-enc-file-input', [overPath]);
  await page.waitFor("!document.getElementById('cf-enc-error-box').hidden", 15000);
  console.log('oversize encrypt rejection:', await page.evaluate("document.getElementById('cf-enc-error-box').textContent"));
  await page.evaluate("document.getElementById('cf-mode-decrypt').click(); true");
  const overCfo = join(dir, 'over64.cfo');
  writeFileSync(overCfo, Buffer.alloc(67 * 1024 * 1024));
  await page.setFileInput('#cf-file-input', [overCfo]);
  await page.waitFor("!document.getElementById('cf-error-box').hidden", 15000);
  console.log('oversize decrypt rejection:', await page.evaluate("document.getElementById('cf-error-box').textContent"));
} finally {
  await page.close();
}
