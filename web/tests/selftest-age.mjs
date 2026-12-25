import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';
import { enableFastAgeEncryption } from './age-node.mjs';

const url = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const dlDir = resolve('.build/web-prod/downloads-agesmoke');
const page = await openPage(url, { downloadDir: dlDir, width: 1280, height: 1100 });
await enableFastAgeEncryption(page);
try {
  console.log('initial', await page.evaluate(`({age: typeof globalThis.age, methods: globalThis.age ? Object.keys(globalThis.age) : null, scripts: document.querySelectorAll('script').length})`));
  console.log('log entries after load', page.events.filter(e => e.method === 'Log.entryAdded').slice(0, 5).map(e => e.params.entry.level + ': ' + e.params.entry.text));
  await page.evaluate("document.getElementById('cf-format-age').click(); true");
  await sleep(180);
  console.log('age ui', await page.evaluate(`({
    pressed: document.getElementById('cf-format-age').getAttribute('aria-pressed'),
    brand: document.getElementById('cf-brand-meta').textContent,
    footer: document.getElementById('cf-footer-meta').textContent,
    keyTitle: document.getElementById('cf-key-title').textContent,
    keyDesc: document.getElementById('cf-key-desc').textContent,
    gen: document.getElementById('cf-gen-key-btn').textContent,
    payloadTitle: document.getElementById('cf-payload-title').textContent,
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
    hint: document.getElementById('cf-secret-hint').textContent,
    hintTone: document.getElementById('cf-secret-hint').dataset.tone,
  })`));
  const t = Date.now();
  await page.evaluate("document.getElementById('cf-demo-btn').click(); true");
  await page.waitFor(`(() => {
    const btn = document.getElementById('cf-demo-btn');
    const dec = document.getElementById('cf-decrypt-btn');
    const err = document.getElementById('cf-error-box');
    const s = document.getElementById('cf-overall-status').textContent;
    return !btn.disabled && !dec.disabled && (s.startsWith('Verified') || !err.hidden);
  })()`, 120000);
  console.log('selftest took', Date.now() - t, 'ms');
  const result = await page.evaluate(`({
    status: document.getElementById('cf-overall-status').textContent,
    errorHidden: document.getElementById('cf-error-box').hidden,
    error: document.getElementById('cf-error-box').textContent,
    badges: [...document.querySelectorAll('#age-checklist .cf-badge')].map(b => b.dataset.status + ':' + b.textContent),
    preview: document.getElementById('cf-plaintext-out').textContent.slice(0, 220),
    meta: ['armor','version','recipient','work','cipher','salt','filesize','ptsize'].map(k => document.getElementById('age-meta-' + k).textContent),
    progressHidden: document.getElementById('cf-decrypt-progress').hidden,
  })`);
  console.log('selftest result', result);
  const logErrors = page.events.filter(e => e.method === 'Log.entryAdded' && e.params.entry.level === 'error').map(e => e.params.entry.text);
  console.log('log errors', logErrors);
  const exceptions = page.events.filter(e => e.method === 'Runtime.exceptionThrown');
  console.log('exceptions', exceptions.map(e => e.params.exceptionDetails.text + ' ' + (e.params.exceptionDetails.exception?.description || '').slice(0, 500)));
  const requests = [...new Set(page.events.filter(e => e.method === 'Network.requestWillBeSent').map(e => e.params.request.url))];
  console.log('requests', requests);
  if (!result.errorHidden || !result.status.startsWith('Verified & decrypted') ||
      !result.preview.includes('age symmetric self-test') ||
      !result.badges.every(b => b.startsWith('pass:')) ||
      logErrors.length > 0 || exceptions.length > 0 ||
      requests.some(u => !u.startsWith('file:') && !u.startsWith('data:'))) {
    throw new Error('age self-test verification failed');
  }
} finally {
  await page.close();
}
