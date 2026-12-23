import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const root = process.cwd();
const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const fixture = (name) => resolve('.build/web-prod/fixtures', name);
const dlDir = resolve('.build/web-prod/downloads-smoke');
const page = await openPage(pageUrl, { downloadDir: dlDir, width: 1280, height: 1100 });
try {
  console.log('initial', await page.evaluate(`JSON.stringify({
    hint: document.getElementById('cf-secret-hint').textContent,
    hintTone: document.getElementById('cf-secret-hint').dataset.tone,
    warningHidden: document.getElementById('crypto-warning').hidden,
    errorHidden: document.getElementById('cf-error-box').hidden,
    decryptDisabled: document.getElementById('cf-decrypt-btn').disabled,
    styleAttrs: document.querySelectorAll('[style]').length,
    buttonsWithoutType: [...document.querySelectorAll('button')].filter(b => b.getAttribute('type') !== 'button').length
  })`));

  const secret = readFileSync(fixture('hello.txt.secret.txt'), 'utf8').trim();
  await page.evaluate(`(() => { const el = document.getElementById('cf-secret-input'); el.value = ${JSON.stringify(secret)}; el.dispatchEvent(new Event('input', { bubbles: true })); return document.getElementById('cf-secret-hint').textContent; })()`);
  await page.setFileInput('#cf-file-input', [fixture('hello.txt.cfo')]);
  await page.waitFor("!document.getElementById('cf-loaded-file-banner').hidden && document.getElementById('cf-loaded-file-info').textContent.includes('hello.txt.cfo')");
  console.log('loaded', await page.evaluate("document.getElementById('cf-loaded-file-info').textContent"));
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor(`(() => { const btn = document.getElementById('cf-decrypt-btn'); const err = document.getElementById('cf-error-box'); const s = document.getElementById('cf-overall-status').textContent; return !btn.disabled && (s.startsWith('Verified') || !err.hidden); })()`, 20000);
  console.log('result', await page.evaluate(`JSON.stringify({
    status: document.getElementById('cf-overall-status').textContent,
    statusTone: document.getElementById('cf-overall-status').dataset.tone,
    errorHidden: document.getElementById('cf-error-box').hidden,
    error: document.getElementById('cf-error-box').textContent,
    badges: [...document.querySelectorAll('#cf-checklist .cf-badge')].map(b => b.dataset.status + ':' + b.textContent),
    preview: document.getElementById('cf-plaintext-out').textContent,
    note: document.getElementById('cf-preview-note').textContent,
    downloadDisabled: document.getElementById('cf-download-btn').disabled,
    copyDisabled: document.getElementById('cf-copy-plain-btn').disabled,
    meta: ['salt','nonce','segments','filesize','ptsize'].map(k => document.getElementById('cf-meta-' + k).textContent)
  })`));
  await page.evaluate("document.getElementById('cf-download-btn').click(); true");
  let outFile;
  for (let i = 0; i < 100 && !outFile; i++) {
    const files = readdirSync(dlDir).filter((f) => !f.endsWith('.crdownload'));
    if (files.length) outFile = files[0];
    else await sleep(100);
  }
  console.log('download', outFile, outFile ? readFileSync(resolve(dlDir, outFile)).length : -1);
  if (outFile) {
    const got = createHash('sha256').update(readFileSync(resolve(dlDir, outFile))).digest('hex');
    const want = createHash('sha256').update(readFileSync(fixture('hello.txt'))).digest('hex');
    console.log('hash match', got === want, 'name', outFile);
  }
  await page.screenshot(resolve('.build/web-prod/screenshots/desktop-smoke.png'));
  console.log('network requests', page.events.filter(e => e.method === 'Network.requestWillBeSent').map(e => e.params.request.url));
  console.log('log entries', page.events.filter(e => e.method === 'Log.entryAdded').map(e => e.params.entry.level + ': ' + e.params.entry.text));
  console.log('exceptions', page.events.filter(e => e.method === 'Runtime.exceptionThrown').length);
} finally {
  await page.close();
}
