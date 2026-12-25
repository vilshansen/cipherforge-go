import { readFileSync, mkdirSync, rmSync, readdirSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const fixtureDir = resolve('.build/web-prod/fixtures');
const dlDir = resolve('.build/web-prod/ui-test-downloads');
rmSync(dlDir, { recursive: true, force: true });
mkdirSync(dlDir, { recursive: true });
const url = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const results = [];
function ok(name, cond, detail) { results.push([name, !!cond]); console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : '')); if (!cond) throw new Error('failed: ' + name); }
function eq(name, got, want) { ok(name, got === want, got === want ? '' : `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); }

const page = await openPage(url, { downloadDir: dlDir, width: 1280, height: 1100 });
try {
  console.log('\n== UI defaults and requested changes ==');
  const initial = await page.evaluate(`(() => {
    const visibleText = document.body.innerText;
    const modeGroup = document.querySelector('[aria-label="Operation mode"]');
    return {
      title: document.title,
      metaDesc: document.querySelector('meta[name="description"]').content,
      visibleHasV9: /v9|v11|Format v9|Binary v11/i.test(visibleText),
      visibleTextStart: visibleText.slice(0, 500),
      modeOrder: [...modeGroup.querySelectorAll('button')].map(b => b.id),
      modePressed: [...modeGroup.querySelectorAll('button')].map(b => b.getAttribute('aria-pressed')),
      encryptPanelHidden: document.getElementById('cf-encrypt-panel').hidden,
      decryptPanelHidden: document.getElementById('cf-decrypt-panel').hidden,
      formatCipherforge: document.getElementById('cf-format-cipherforge').textContent,
      brand: document.getElementById('cf-brand-meta').textContent,
      footer: document.getElementById('cf-footer-meta').textContent,
      decryptButton: document.getElementById('cf-decrypt-btn').textContent,
      encryptButton: document.getElementById('cf-encrypt-btn').textContent,
      encryptDesc: document.getElementById('cf-enc-input-desc').textContent,
      plaintextPlaceholder: document.getElementById('cf-enc-plaintext-input').placeholder,
      cipherforgeChecklistText: document.getElementById('cf-checklist').innerText,
      metadataTitle: document.getElementById('cf-metadata-title').textContent,
      rawHexButton: !!document.getElementById('cf-secret-mode-hex'),
      base32Button: !!document.getElementById('cf-secret-mode-b32'),
      formatControlsExists: !!document.getElementById('cf-secret-format-controls'),
      secretRowButtons: [...document.querySelectorAll('.secret-row button')].map(b => b.textContent),
      anyRawHexText: /raw hex/i.test(visibleText),
      detailsHidden: document.getElementById('cf-details').hidden,
      detailsContainsChecklist: document.getElementById('cf-details').contains(document.getElementById('cf-checklist')),
      detailsContainsMeta: document.getElementById('cf-details').contains(document.getElementById('cf-meta-cipherforge')),
      errorInsideDetails: document.getElementById('cf-details').contains(document.getElementById('cf-error-box')),
      toggle: {
        text: document.getElementById('cf-details-toggle').textContent,
        expanded: document.getElementById('cf-details-toggle').getAttribute('aria-expanded'),
        controls: document.getElementById('cf-details-toggle').getAttribute('aria-controls'),
      },
      allText: visibleText,
    };
  })()`);
  eq('title has no version', initial.title, 'Cipherforge Multi-Format Encryptor');
  ok('meta description has no version', !/v9|v11/i.test(initial.metaDesc), initial.metaDesc);
  eq('visible text has no v9/v11 refs in default Cipherforge view', initial.visibleHasV9, false);
  ok('visible text says Cipherforge', initial.visibleTextStart.includes('Cipherforge'));
  eq('mode buttons order is Encrypt then Decrypt', JSON.stringify(initial.modeOrder), JSON.stringify(['cf-mode-encrypt', 'cf-mode-decrypt']));
  eq('Encrypt is pressed by default', initial.modePressed[0], 'true');
  eq('Decrypt is not pressed by default', initial.modePressed[1], 'false');
  eq('Encrypt panel is visible by default', initial.encryptPanelHidden, false);
  eq('Decrypt panel is hidden by default', initial.decryptPanelHidden, true);
  eq('format label is just Cipherforge', initial.formatCipherforge, 'Cipherforge');
  ok('brand says Cipherforge without versions', initial.brand.startsWith('Cipherforge') && !/v9|v11/.test(initial.brand), initial.brand);
  ok('footer says Cipherforge without versions', initial.footer.startsWith('Cipherforge') && !/v9|v11/.test(initial.footer), initial.footer);
  eq('decrypt button text exact', initial.decryptButton, 'Verify & decrypt Cipherforge');
  ok('encrypt button text has Cipherforge without v9', initial.encryptButton.includes('Cipherforge') && !/v9/.test(initial.encryptButton), initial.encryptButton);
  ok('encrypt description has Cipherforge without v9', initial.encryptDesc.includes('Cipherforge') && !/v9/.test(initial.encryptDesc), initial.encryptDesc);
  ok('plaintext placeholder has Cipherforge without v9', initial.plaintextPlaceholder.includes('Cipherforge') && !/v9/.test(initial.plaintextPlaceholder), initial.plaintextPlaceholder);
  ok('Cipherforge checklist has no v9 reference', !/v9/i.test(initial.cipherforgeChecklistText), initial.cipherforgeChecklistText.replace(/\s+/g, ' ').slice(0, 300));
  eq('metadata heading is Parsed metadata', initial.metadataTitle, 'Parsed metadata');
  eq('Raw hex button removed', initial.rawHexButton, false);
  eq('Base32 button removed', initial.base32Button, false);
  eq('secret format controls group removed', initial.formatControlsExists, false);
  eq('no format buttons remain in the secret row', initial.secretRowButtons.length, 0);
  eq('no Raw hex text in UI', initial.anyRawHexText, false);
  eq('verification details hidden by default', initial.detailsHidden, true);
  eq('details contains pipeline', initial.detailsContainsChecklist, true);
  eq('details contains metadata', initial.detailsContainsMeta, true);
  eq('error box remains outside hidden details', initial.errorInsideDetails, false);
  eq('toggle text initially Show', initial.toggle.text, 'Show verification details');
  eq('toggle aria-expanded false', initial.toggle.expanded, 'false');
  eq('toggle controls cf-details', initial.toggle.controls, 'cf-details');

  console.log('\n== Decrypt mode switch ==');
  await page.evaluate("document.getElementById('cf-mode-decrypt').click(); true");
  const decryptView = await page.evaluate("({encHidden:document.getElementById('cf-encrypt-panel').hidden, decHidden:document.getElementById('cf-decrypt-panel').hidden, encPressed:document.getElementById('cf-mode-encrypt').getAttribute('aria-pressed'), decPressed:document.getElementById('cf-mode-decrypt').getAttribute('aria-pressed')})");
  ok('Decrypt button switches panels', decryptView.encHidden && !decryptView.decHidden && decryptView.decPressed === 'true' && decryptView.encPressed === 'false', JSON.stringify(decryptView));

  console.log('\n== Verification details toggle ==');
  await page.evaluate("document.getElementById('cf-details-toggle').click(); true");
  const opened = await page.evaluate("({hidden:document.getElementById('cf-details').hidden, expanded:document.getElementById('cf-details-toggle').getAttribute('aria-expanded'), text:document.getElementById('cf-details-toggle').textContent, visible:document.getElementById('cf-details').getBoundingClientRect().height > 0})");
  ok('Show button reveals details', opened.hidden === false && opened.expanded === 'true' && opened.visible, JSON.stringify(opened));
  eq('toggle text becomes Hide', opened.text, 'Hide verification details');
  await page.evaluate("document.getElementById('cf-details-toggle').click(); true");
  const closed = await page.evaluate("({hidden:document.getElementById('cf-details').hidden, expanded:document.getElementById('cf-details-toggle').getAttribute('aria-expanded'), text:document.getElementById('cf-details-toggle').textContent})");
  ok('Hide button collapses details', closed.hidden === true && closed.expanded === 'false', JSON.stringify(closed));
  eq('toggle text returns to Show', closed.text, 'Show verification details');

  console.log('\n== Decrypt flow with details hidden, then show populated details ==');
  const secret = readFileSync(join(fixtureDir, 'hello.txt.secret.txt'), 'utf8').trim();
  await page.evaluate(`(() => { const el=document.getElementById('cf-secret-input'); el.value=${JSON.stringify(secret)}; el.dispatchEvent(new Event('input',{bubbles:true})); return true; })()`);
  await page.setFileInput('#cf-file-input', [join(fixtureDir, 'hello.txt.cfo')]);
  await page.waitFor("!document.getElementById('cf-loaded-file-banner').hidden && document.getElementById('cf-loaded-file-info').textContent.includes('hello.txt.cfo')");
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor(`(() => { const b=document.getElementById('cf-decrypt-btn'); return !b.disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified') || !document.getElementById('cf-error-box').hidden); })()`, 30000);
  let state = await page.evaluate(`({status:document.getElementById('cf-overall-status').textContent, errorHidden:document.getElementById('cf-error-box').hidden, detailsHidden:document.getElementById('cf-details').hidden, preview:document.getElementById('cf-plaintext-out').textContent, metaSalt:document.getElementById('cf-meta-salt').textContent, downloadDisabled:document.getElementById('cf-download-btn').disabled})`);
  ok('decrypt succeeds with details collapsed', state.errorHidden && state.status === 'Verified & decrypted 60 bytes' && state.downloadDisabled === false, JSON.stringify(state));
  eq('details remain collapsed after decrypt', state.detailsHidden, true);
  ok('metadata was still populated while hidden', /^[0-9a-f]{32}$/.test(state.metaSalt), state.metaSalt);
  await page.evaluate("document.getElementById('cf-details-toggle').click(); true");
  state = await page.evaluate(`({
    hidden:document.getElementById('cf-details').hidden,
    badges:[...document.querySelectorAll('#cf-checklist .cf-badge')].map(b=>b.dataset.status+':'+b.textContent),
    metaSalt:document.getElementById('cf-meta-salt').textContent,
    metaPlain:document.getElementById('cf-meta-ptsize').textContent,
  })`);
  ok('Show verification details reveals populated pipeline', state.hidden === false && state.badges.every(b => b.startsWith('pass:') || b.startsWith('skip:')) && state.badges.slice(1).every(b => b.startsWith('pass:')), JSON.stringify(state));
  eq('revealed metadata plaintext length', state.metaPlain, '60 bytes');
  await page.evaluate("document.getElementById('cf-details-toggle').click(); true");

  console.log('\n== Error stays visible while details are hidden ==');
  await page.evaluate(`(() => { const el=document.getElementById('cf-secret-input'); el.value='wrong secret for this file'; el.dispatchEvent(new Event('input',{bubbles:true})); return true; })()`);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor(`(() => { const b=document.getElementById('cf-decrypt-btn'); return !b.disabled && (!document.getElementById('cf-error-box').hidden || document.getElementById('cf-overall-status').textContent.startsWith('Verified')); })()`, 30000);
  state = await page.evaluate("({errorHidden:document.getElementById('cf-error-box').hidden, error:document.getElementById('cf-error-box').textContent, detailsHidden:document.getElementById('cf-details').hidden, status:document.getElementById('cf-overall-status').textContent, downloadDisabled:document.getElementById('cf-download-btn').disabled})");
  ok('error box visible with collapsed details', state.errorHidden === false && /Invalid secret|Verification failed/i.test(state.error + state.status) && state.detailsHidden === true, JSON.stringify(state));
  eq('failed decrypt disables download', state.downloadDisabled, true);

  console.log('\n== OpenPGP view also has no stale version labels ==');
  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(150);
  const pgp = await page.evaluate("({textHasV9:/v9|v11/i.test(document.body.innerText), formatLabels:[document.getElementById('cf-format-cipherforge').textContent,document.getElementById('cf-format-openpgp').textContent], formatControlsGone:!document.getElementById('cf-secret-format-controls'), detailsHidden:document.getElementById('cf-details').hidden})");
  eq('OpenPGP visible text has no v9/v11 refs', pgp.textHasV9, false);
  eq('format labels are Cipherforge / OpenPGP', JSON.stringify(pgp.formatLabels), JSON.stringify(['Cipherforge', 'OpenPGP']));
  ok('Base32/hex controls stay gone in OpenPGP mode', pgp.formatControlsGone === true);
  eq('details still hidden in OpenPGP mode', pgp.detailsHidden, true);
  await page.evaluate("document.getElementById('cf-details-toggle').click(); true");
  const pgpOpen = await page.evaluate("({hidden:document.getElementById('cf-details').hidden, pgpChecklistHidden:document.getElementById('pgp-checklist').hidden, cfChecklistHidden:document.getElementById('cf-checklist').hidden})");
  ok('details toggle works for OpenPGP', pgpOpen.hidden === false && pgpOpen.pgpChecklistHidden === false && pgpOpen.cfChecklistHidden === true, JSON.stringify(pgpOpen));
  await page.evaluate("document.getElementById('cf-details-toggle').click(); true");
} finally {
  await page.close();
}
console.log(`\nTOTAL ${results.length} checks, 0 failed`);
