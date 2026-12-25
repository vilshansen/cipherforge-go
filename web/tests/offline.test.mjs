import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';
import { enableFastAgeEncryption } from './age-node.mjs';

const url = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const page = await openPage(url, { offline: true, width: 1280, height: 1000 });
await enableFastAgeEncryption(page);
let checks = 0;
function ok(name, cond, detail) { console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : '')); if (!cond) throw new Error('failed: ' + name); checks++; }
async function runSelfTest(format) {
  await page.evaluate(`document.getElementById('cf-format-${format}').click(); true`);
  await sleep(120);
  await page.evaluate("document.getElementById('cf-demo-btn').click(); true");
  await page.waitFor(`(() => { const b=document.getElementById('cf-demo-btn'); return !b.disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified & decrypted') || !document.getElementById('cf-error-box').hidden); })()`, 120000);
  const r = await page.evaluate("({status:document.getElementById('cf-overall-status').textContent, error:document.getElementById('cf-error-box').textContent, errorHidden:document.getElementById('cf-error-box').hidden})");
  ok(`offline self-test: ${format}`, r.errorHidden && r.status.startsWith('Verified & decrypted'), r.status + ' ' + r.error);
}
try {
  const init = await page.evaluate(`({openpgp: typeof globalThis.openpgp, age: typeof globalThis.age, ageExports: Object.keys(globalThis.age || {}), scripts: document.querySelectorAll('script').length, externalScripts: [...document.querySelectorAll('script[src]')].length, links: [...document.querySelectorAll('link')].map(l => l.rel + ':' + l.href.slice(0, 20)), stylesheets: document.querySelectorAll('link[rel=stylesheet]').length, resourceEntries: performance.getEntriesByType('resource').length})`);
  ok('offline: OpenPGP.js JS available inline', init.openpgp === 'object');
  ok('offline: age JS available inline', init.age === 'object' && init.ageExports.length === 3, JSON.stringify(init.ageExports));
  ok('offline: only inline scripts', init.scripts === 3 && init.externalScripts === 0);
  ok('offline: no external stylesheets or resources', init.stylesheets === 0 && init.resourceEntries === 0, JSON.stringify(init.links));
  await page.evaluate("document.getElementById('cf-mode-decrypt').click(); true");
  await runSelfTest('cipherforge');
  await runSelfTest('openpgp');
  await runSelfTest('age');
  const external = page.events.filter((e) => e.method === 'Network.requestWillBeSent').map((e) => e.params.request.url).filter((u) => !u.startsWith('file:') && !u.startsWith('blob:') && !u.startsWith('data:'));
  ok('offline: zero external requests', external.length === 0, JSON.stringify([...new Set(external)]));
  const failedRequests = page.events.filter((e) => e.method === 'Network.loadingFailed');
  ok('offline: no failed resource loads', failedRequests.length === 0, JSON.stringify(failedRequests.slice(0, 2).map((e) => e.params.errorText)));
  console.log('OFFLINE CHECKS PASSED:', checks);
} finally {
  await page.close();
}
