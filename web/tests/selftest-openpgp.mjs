import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const url = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const dlDir = resolve('.build/web-prod/downloads-pgpsmoke');
const page = await openPage(url, { downloadDir: dlDir, width: 1280, height: 1100 });
try {
  console.log('initial', await page.evaluate(`({
    pgp: typeof globalThis.openpgp, version: globalThis.openpgp && (globalThis.openpgp.version || 'loaded'),
    hint: document.getElementById('cf-secret-hint').textContent,
    formatC: document.getElementById('cf-format-cipherforge').getAttribute('aria-pressed'),
    formatP: document.getElementById('cf-format-openpgp').getAttribute('aria-pressed'),
    scripts: document.querySelectorAll('script').length,
    checklistHidden: document.getElementById('pgp-checklist').hidden,
  })`));
  console.log('log entries after load', page.events.filter(e => e.method === 'Log.entryAdded').map(e => e.params.entry.level + ': ' + e.params.entry.text).slice(0, 10));
  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(200);
  console.log('openpgp ui', await page.evaluate(`({
    pressed: document.getElementById('cf-format-openpgp').getAttribute('aria-pressed'),
    title: document.getElementById('cf-key-title').textContent,
    desc: document.getElementById('cf-key-desc').textContent,
    gen: document.getElementById('cf-gen-key-btn').textContent,
    decrypt: document.getElementById('cf-decrypt-btn').textContent,
    encrypt: document.getElementById('cf-encrypt-btn').textContent,
    metadata: document.getElementById('cf-metadata-title').textContent,
    checklistHidden: document.getElementById('pgp-checklist').hidden,
    cfChecklistHidden: document.getElementById('cf-checklist').hidden,
    hint: document.getElementById('cf-secret-hint').textContent,
    brand: document.getElementById('cf-brand-meta').textContent,
  })`));
  await page.evaluate("document.getElementById('cf-demo-btn').click(); true");
  await page.waitFor(`(() => {
    const btn = document.getElementById('cf-demo-btn');
    const err = document.getElementById('cf-error-box');
    const s = document.getElementById('cf-overall-status').textContent;
    return !btn.disabled && (s.startsWith('Verified') || !err.hidden);
  })()`, 60000);
  const result = await page.evaluate(`({
    status: document.getElementById('cf-overall-status').textContent,
    errorHidden: document.getElementById('cf-error-box').hidden,
    error: document.getElementById('cf-error-box').textContent,
    badges: [...document.querySelectorAll('#pgp-checklist .cf-badge')].map(b => b.dataset.status + ':' + b.textContent),
    preview: document.getElementById('cf-plaintext-out').textContent.slice(0, 200),
    meta: ['armor','cipher','skesk','s2k','integrity','filesize','ptsize'].map(k => document.getElementById('pgp-meta-' + k).textContent),
    hint: document.getElementById('cf-secret-hint').textContent,
    progressHidden: document.getElementById('cf-decrypt-progress').hidden,
  })`);
  console.log('selftest result', result);
  const logErrors = page.events.filter(e => e.method === 'Log.entryAdded' && e.params.entry.level === 'error').map(e => e.params.entry.text);
  console.log('log errors', logErrors);
  const exceptions = page.events.filter(e => e.method === 'Runtime.exceptionThrown');
  console.log('exceptions', exceptions.map(e => e.params.exceptionDetails.text + ' ' + (e.params.exceptionDetails.exception?.description || '').slice(0, 300)));
  const requests = [...new Set(page.events.filter(e => e.method === 'Network.requestWillBeSent').map(e => e.params.request.url))];
  console.log('requests', requests);
  if (!result.errorHidden || !result.status.startsWith('Verified & decrypted') ||
      !result.preview.includes('OpenPGP symmetric self-test') ||
      !result.badges.every(b => b.startsWith('pass:')) ||
      logErrors.length > 0 || exceptions.length > 0 ||
      requests.some(u => !u.startsWith('file:') && !u.startsWith('data:'))) {
    throw new Error('OpenPGP self-test verification failed');
  }
} finally {
  await page.close();
}
