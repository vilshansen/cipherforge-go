import { readFileSync, readdirSync, rmSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const dlDir = resolve('.build/web-prod/downloads-selftest');
rmSync(dlDir, { recursive: true, force: true });
mkdirSync(dlDir, { recursive: true });
const page = await openPage(pageUrl, { downloadDir: dlDir, width: 1280, height: 1100 });
try {
  await page.evaluate("document.getElementById('cf-demo-btn').click(); true");
  await page.waitFor(`(() => {
    const btn = document.getElementById('cf-demo-btn');
    const dec = document.getElementById('cf-decrypt-btn');
    const s = document.getElementById('cf-overall-status').textContent;
    return !btn.disabled && !dec.disabled && s.startsWith('Verified');
  })()`, 30000);
  const r = await page.evaluate(`({
    status: document.getElementById('cf-overall-status').textContent,
    preview: document.getElementById('cf-plaintext-out').textContent.slice(0, 260),
    secretGroups: document.getElementById('cf-secret-input').value.split('-').length,
    secretHint: document.getElementById('cf-secret-hint').textContent,
    decryptShown: !document.getElementById('cf-decrypt-panel').hidden,
    errorHidden: document.getElementById('cf-error-box').hidden,
    badges: [...document.querySelectorAll('#cf-checklist .cf-badge')].map(b => b.dataset.status),
    demoText: document.getElementById('cf-demo-btn').textContent,
    downloadDisabled: document.getElementById('cf-download-btn').disabled,
  })`);
  console.log(JSON.stringify(r, null, 2));
  if (!r.errorHidden || !r.status.startsWith('Verified') || !r.preview.includes('self-test') || r.secretGroups !== 13 || r.downloadDisabled) throw new Error('selftest failed');
  await page.evaluate("document.getElementById('cf-download-btn').click(); true");
  let file;
  for (let i = 0; i < 100 && !file; i++) {
    const files = readdirSync(dlDir).filter((f) => !f.endsWith('.crdownload'));
    if (files.length) file = files[0]; else await sleep(80);
  }
  console.log('download', file, file ? readFileSync(resolve(dlDir, file)).length : -1);
  if (!file) throw new Error('selftest download failed');
  console.log('download begins:', JSON.stringify(readFileSync(resolve(dlDir, file), 'utf8').slice(0, 100)));

  // Run self-test a second time to confirm state is reset correctly.
  await page.evaluate("document.getElementById('cf-demo-btn').click(); true");
  await page.waitFor(`(() => { const btn=document.getElementById('cf-demo-btn'); return !btn.disabled && !document.getElementById('cf-decrypt-btn').disabled && document.getElementById('cf-overall-status').textContent.startsWith('Verified'); })()`, 30000);
  console.log('second selftest OK');

  // Clipboard handling (mock clipboard API to inspect what Copy key / Copy armor send).
  await page.evaluate(`(() => {
    window.__copied = null;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (t) => { window.__copied = t; } } });
    return true;
  })()`);
  await page.evaluate("document.getElementById('cf-copy-key-btn').click(); true");
  await sleep(100);
  const copyKeyOk = await page.evaluate("window.__copied === document.getElementById('cf-secret-input').value.trim()");
  console.log('copy key matches input:', copyKeyOk, 'length', await page.evaluate("window.__copied && window.__copied.length"));
  if (!copyKeyOk) throw new Error('copy key handler failed');
  await page.evaluate("document.getElementById('cf-mode-encrypt').click(); document.getElementById('cf-enc-plaintext-input').value='copy-check'; document.getElementById('cf-enc-plaintext-input').dispatchEvent(new Event('input',{bubbles:true})); true");
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-encrypt-btn').disabled && document.getElementById('cf-enc-status').textContent.startsWith('Encrypted')", 20000);
  await page.evaluate("document.getElementById('cf-copy-armor-btn').click(); true");
  await sleep(100);
  const copyArmorOk = await page.evaluate("window.__copied && window.__copied.startsWith('-----BEGIN CIPHERFORGE MESSAGE-----') && window.__copied.endsWith('-----END CIPHERFORGE MESSAGE-----\\n')");
  console.log('copy armor matches state text:', copyArmorOk);
  if (!copyArmorOk) throw new Error('copy armor handler failed');

  // Visibility toggle + clear behaviour.
  await page.evaluate("document.getElementById('cf-toggle-key-vis-btn').click(); true");
  const vis = await page.evaluate("({type:document.getElementById('cf-secret-input').type, text:document.getElementById('cf-toggle-key-vis-btn').textContent, pressed:document.getElementById('cf-toggle-key-vis-btn').getAttribute('aria-pressed')})");
  console.log('visibility toggle:', vis);
  if (vis.type !== 'text' || vis.text !== 'Hide key' || vis.pressed !== 'true') throw new Error('visibility toggle failed');
  await page.evaluate("document.getElementById('cf-secret-input').value='UPPER'; document.getElementById('cf-secret-input').dispatchEvent(new Event('input',{bubbles:true})); true");
  const invalidated = await page.evaluate("({armor:document.getElementById('cf-enc-dl-armor-btn').disabled, status:document.getElementById('cf-enc-status').textContent, hint:document.getElementById('cf-secret-hint').textContent})");
  console.log('editing secret invalidates outputs:', invalidated);
  if (!invalidated.armor || invalidated.status !== '' || !invalidated.hint.includes('non-zero trailing bits')) throw new Error('secret edit invalidation failed');
  await page.evaluate("document.getElementById('cf-enc-clear-btn').click(); true");
  const clearedEnc = await page.evaluate("({text:document.getElementById('cf-enc-plaintext-input').value, meta:document.getElementById('cf-enc-meta').textContent, disabled:document.getElementById('cf-enc-dl-bin-btn').disabled})");
  console.log('encrypt clear:', clearedEnc);
  if (clearedEnc.text !== '' || clearedEnc.meta !== 'No encrypted output yet.' || clearedEnc.disabled !== true) throw new Error('encrypt clear failed');
  await page.evaluate("document.getElementById('cf-clear-key-btn').click(); true");
  const clearedKey = await page.evaluate("({value:document.getElementById('cf-secret-input').value, hint:document.getElementById('cf-secret-hint').textContent})");
  console.log('key clear:', clearedKey);
  if (clearedKey.value !== '' || !clearedKey.hint.includes('Enter or generate a 32-byte secret key')) throw new Error('key clear failed');
  console.log('CipherForge self-test checks passed');
} finally {
  await page.close();
}
