import { readFileSync, mkdirSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const url = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const dlDir = resolve('.build/web-prod/hardening/downloads');
rmSync(dlDir, { recursive: true, force: true }); mkdirSync(dlDir, { recursive: true });
const hard = resolve('.build/web-prod/hardening');
const agePass = JSON.parse(readFileSync(resolve('.build/web-prod/age-fixtures/manifest.json'), 'utf8')).passphrase;
let pass = 0;
function ok(name, cond, detail) { console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : '')); if (!cond) throw new Error('failed: ' + name); pass++; }
const page = await openPage(url, { downloadDir: dlDir, width: 1280, height: 1000 });
async function reload() {
  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(120);
}
async function setup(format, mode, passphrase) {
  await page.evaluate(`document.getElementById('cf-format-${format}').click(); true`);
  await sleep(100);
  await page.evaluate(`document.getElementById('cf-mode-${mode}').click(); true`);
  await sleep(60);
  await page.evaluate(`(() => { const el=document.getElementById('cf-secret-input'); el.value=${JSON.stringify(passphrase)}; el.dispatchEvent(new Event('input',{bubbles:true})); return true; })()`);
}
async function waitDone() {
  await page.waitFor(`(() => { const b=document.getElementById('cf-decrypt-btn'); const e=document.getElementById('cf-error-box'); return !b.disabled && (!e.hidden || document.getElementById('cf-overall-status').textContent.startsWith('Verified')); })()`, 180000);
  await sleep(40);
}
try {
  // OpenPGP decompression-bomb message: tiny ciphertext, ~70 MiB inner data.
  await reload();
  await setup('openpgp', 'decrypt', 'openpgp compressed bomb passphrase');
  await page.setFileInput('#cf-file-input', [join(hard, 'compressed-bomb.pgp')]);
  await page.waitFor("!document.getElementById('cf-loaded-file-banner').hidden && document.getElementById('cf-loaded-file-info').textContent.includes('compressed-bomb.pgp')", 30000);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await waitDone();
  let r = await page.evaluate("({error:document.getElementById('cf-error-box').textContent, errorHidden:document.getElementById('cf-error-box').hidden, downloadDisabled:document.getElementById('cf-download-btn').disabled, badge:document.querySelector('#pgp-checklist li[data-step=integrity] .cf-badge').dataset.status, preview:document.getElementById('cf-plaintext-out').dataset.placeholder})");
  ok('OpenPGP decompression bomb rejected by resource limit', r.errorHidden === false && /resource limit/i.test(r.error), r.error);
  ok('OpenPGP bomb: integrity badge marks failure', r.badge === 'fail', r.badge);
  ok('OpenPGP bomb: download disabled and no preview', r.downloadDisabled === true && r.preview === 'true');

  // age with a scrypt work factor above the browser limit.
  await reload();
  await setup('age', 'decrypt', agePass);
  await page.setFileInput('#cf-file-input', [join(hard, 'age-logn19.age')]);
  await page.waitFor("!document.getElementById('cf-loaded-file-banner').hidden && document.getElementById('cf-loaded-file-info').textContent.includes('age-logn19.age')", 30000);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await waitDone();
  r = await page.evaluate("({error:document.getElementById('cf-error-box').textContent, downloadDisabled:document.getElementById('cf-download-btn').disabled, recipient:document.querySelector('#age-checklist li[data-step=recipient] .cf-badge').dataset.status, scrypt:document.querySelector('#age-checklist li[data-step=scrypt] .cf-badge').dataset.status})");
  ok('age scrypt logN 19 rejected by browser memory cap', /exceeds the browser edition maximum \(18\)/i.test(r.error), r.error);
  ok('age logN 19: recipient badge fail', r.recipient === 'fail' && r.scrypt === 'idle');
  ok('age logN 19: download disabled', r.downloadDisabled === true);

  // Non-canonical age armor wrapping.
  await reload();
  await setup('age', 'decrypt', agePass);
  const badArmor = readFileSync(join(hard, 'age-noncanonical.asc'), 'utf8');
  await page.evaluate(`(() => { const el=document.getElementById('cf-armor-input'); el.value=${JSON.stringify(badArmor)}; el.dispatchEvent(new Event('input',{bubbles:true})); return true; })()`);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await waitDone();
  r = await page.evaluate("({error:document.getElementById('cf-error-box').textContent, armor:document.querySelector('#age-checklist li[data-step=armor] .cf-badge').dataset.status})");
  ok('non-canonical age armor rejected at armor step', /Invalid age ASCII armor/i.test(r.error) && r.armor === 'fail', r.error);

  console.log('TOTAL hardening checks passed:', pass);
} finally {
  await page.close();
}
