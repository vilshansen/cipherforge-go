import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { openPage } from './cdp.mjs';

const pageUrl = 'file:///' + resolve('web/cipherforge_web.html').replace(/\\/g, '/');
const APP_NAME = 'Cipherforge Multi-Format Encryptor';
let checks = 0;
function ok(name, cond, detail) {
  console.log((cond ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : ''));
  if (!cond) throw new Error('Check failed: ' + name + (detail ? ' — ' + detail : ''));
  checks++;
}
function eq(name, got, want) { ok(name, got === want, got === want ? '' : `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); }
function rgb(text) {
  const m = String(text).match(/rgba?\(([^)]+)\)/);
  if (!m) throw new Error('not an rgb color: ' + text);
  return m[1].split(/[ ,\/]+/).slice(0, 3).map(Number);
}
function luminance(c) {
  const s = c.map((v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
  return 0.2126 * s[0] + 0.7152 * s[1] + 0.0722 * s[2];
}
function contrast(fg, bg) {
  const a = luminance(rgb(fg)), b = luminance(rgb(bg));
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}
const page = await openPage(pageUrl, { width: 1280, height: 1100 });

async function themeSnapshot() {
  return await page.evaluate(`(() => {
    const root = document.documentElement;
    const card = document.querySelector('.card');
    const cardStyle = getComputedStyle(card);
    const bodyStyle = getComputedStyle(document.body);
    return {
      theme: root.dataset.theme,
      stored: (() => { try { return localStorage.getItem('cipherforge-theme'); } catch (_) { return '<unavailable>'; } })(),
      selectValue: document.getElementById('cf-theme-select').value,
      metaScheme: document.querySelector('meta[name="color-scheme"]').content,
      cardBg: cardStyle.backgroundColor,
      bodyBg: bodyStyle.backgroundColor,
      bodyColor: bodyStyle.color,
      mutedColor: getComputedStyle(document.getElementById('cf-key-desc')).color,
      faintColor: getComputedStyle(document.querySelector('.limit-note')).color,
      rootFont: getComputedStyle(root).fontSize,
      bodyFont: bodyStyle.fontSize,
      cardTitleFont: getComputedStyle(document.querySelector('.card-title')).fontSize,
      buttonFont: getComputedStyle(document.getElementById('cf-gen-key-btn')).fontSize,
      textareaFont: getComputedStyle(document.getElementById('cf-enc-plaintext-input')).fontSize,
    };
  })()`);
}

try {
  console.log('\n== Branding, typography, solid borders, and grouping ==');
  const first = await themeSnapshot();
  const brand = await page.evaluate(`({
    title: document.title,
    h1: document.querySelector('h1').textContent,
    meta: document.querySelector('meta[name="description"]').content,
    oldBrandVisible: document.body.innerText.includes('Cipherforge Studio'),
    introTitle: document.getElementById('cf-intro-title').textContent,
    introHistory: document.getElementById('cf-intro-history').textContent,
    introSecurity: document.getElementById('cf-intro-security').textContent,
    dropzoneBorder: [...document.querySelectorAll('.dropzone')].map(el => getComputedStyle(el).borderTopStyle),
    styleHasDashed: document.querySelector('style').textContent.includes('dashed'),
    headerGroups: [...document.querySelectorAll('.header-actions > .control-group')].map(g => ({ label: g.querySelector('.control-label').textContent, buttons: g.querySelectorAll('button,a,select').length })),
    keyGroups: [...document.querySelectorAll('.key-head .control-group')].map(g => g.querySelector('.control-label').textContent),
    keyGroupButtons: [...document.querySelectorAll('.key-head .control-group')].map(g => g.querySelectorAll('button').length),
    outputGroups: [...document.querySelectorAll('#cf-encrypt-panel .section-head .control-group')].map(g => g.querySelector('.control-label').textContent),
  })`);
  eq('renamed title', brand.title, APP_NAME);
  eq('renamed h1', brand.h1, APP_NAME);
  ok('meta description uses the new name', brand.meta.startsWith(APP_NAME + ' —'), brand.meta);
  ok('old Studio name is absent from visible text', brand.oldBrandVisible === false);
  eq('default theme is dark', first.theme, 'dark');
  eq('theme selector shows dark', first.selectValue, 'dark');
  ok('meta color-scheme allows dark and light', first.metaScheme.includes('dark') && first.metaScheme.includes('light'), first.metaScheme);
  ok('root font-size raised to 125% (20px)', Math.abs(parseFloat(first.rootFont) - 20) < 0.01, first.rootFont);
  ok('body text raised about 25% (17.5px)', Math.abs(parseFloat(first.bodyFont) - 17.5) < 0.01, first.bodyFont);
  ok('card title raised about 25% (17.5px)', Math.abs(parseFloat(first.cardTitleFont) - 17.5) < 0.01, first.cardTitleFont);
  ok('button text raised about 25% (14.375px)', Math.abs(parseFloat(first.buttonFont) - 14.375) < 0.01, first.buttonFont);
  ok('textarea text raised about 25% (15px)', Math.abs(parseFloat(first.textareaFont) - 15) < 0.01, first.textareaFont);
  ok('all dropzones have solid borders', brand.dropzoneBorder.length === 2 && brand.dropzoneBorder.every((s) => s === 'solid'), JSON.stringify(brand.dropzoneBorder));
  eq('stylesheet has no dashed border left', brand.styleHasDashed, false);
  eq('header control groups labelled', JSON.stringify(brand.headerGroups.map((g) => g.label)), JSON.stringify(['Format', 'Mode', 'Tools', 'Theme']));
  ok('header groups contain their controls', brand.headerGroups[0].buttons === 3 && brand.headerGroups[1].buttons === 2 && brand.headerGroups[2].buttons === 2 && brand.headerGroups[3].buttons === 1, JSON.stringify(brand.headerGroups));
  eq('key actions split into Generate and Key actions groups', JSON.stringify(brand.keyGroups), JSON.stringify(['Generate', 'Key actions']));
  ok('key group controls are separated', brand.keyGroupButtons[0] === 1 && brand.keyGroupButtons[1] === 3, JSON.stringify(brand.keyGroupButtons));
  eq('encrypt output groups Copy, Download, Continue', JSON.stringify(brand.outputGroups), JSON.stringify(['Copy', 'Download', 'Continue']));

  console.log('\n== Per-format introduction text ==');
  ok('Cipherforge intro is about the native format', brand.introTitle === 'About Cipherforge' && brand.introHistory.includes('native format') && brand.introHistory.includes('cfo'), brand.introTitle);
  ok('Cipherforge intro explains security', brand.introSecurity.includes('AES-256-GCM') && brand.introSecurity.includes('HMAC') && brand.introSecurity.includes('locally'), brand.introSecurity);
  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(100);
  const pgpIntro = await page.evaluate("({title:document.getElementById('cf-intro-title').textContent,history:document.getElementById('cf-intro-history').textContent,security:document.getElementById('cf-intro-security').textContent,keyLabel:document.getElementById('cf-key-actions-label').textContent})");
  eq('OpenPGP intro title switches', pgpIntro.title, 'About OpenPGP');
  ok('OpenPGP intro covers history', pgpIntro.history.includes('GnuPG') && pgpIntro.history.includes('1991'), pgpIntro.history);
  ok('OpenPGP intro covers security policy', pgpIntro.security.includes('AES-256') && pgpIntro.security.includes('SEIPD v1') && pgpIntro.security.includes('locally'), pgpIntro.security);
  eq('key action label says Passphrase actions in OpenPGP mode', pgpIntro.keyLabel, 'Passphrase actions');
  await page.evaluate("document.getElementById('cf-format-age').click(); true");
  await sleep(100);
  const ageIntro = await page.evaluate("({title:document.getElementById('cf-intro-title').textContent,history:document.getElementById('cf-intro-history').textContent,security:document.getElementById('cf-intro-security').textContent})");
  eq('age intro title switches', ageIntro.title, 'About age');
  ok('age intro covers history', ageIntro.history.includes('age') && ageIntro.history.includes('Filippo Valsorda'), ageIntro.history);
  ok('age intro covers security policy', ageIntro.security.includes('scrypt') && ageIntro.security.includes('ChaCha20-Poly1305') && ageIntro.security.includes('locally'), ageIntro.security);
  await page.evaluate("document.getElementById('cf-format-cipherforge').click(); true");
  await sleep(100);

  console.log('\n== Dark/light theme, contrast, and persistence ==');
  const darkContrast = { muted: contrast(first.mutedColor, first.cardBg), body: contrast(first.bodyColor, first.bodyBg), faint: contrast(first.faintColor, first.bodyBg) };
  ok('dark muted text contrast >= 4.5', darkContrast.muted >= 4.5, darkContrast.muted.toFixed(2));
  ok('dark body text contrast >= 7', darkContrast.body >= 7, darkContrast.body.toFixed(2));
  ok('dark faint text contrast >= 4.5', darkContrast.faint >= 4.5, darkContrast.faint.toFixed(2));
  await page.evaluate("(() => { const s=document.getElementById('cf-theme-select'); s.value='light'; s.dispatchEvent(new Event('change',{bubbles:true})); return true; })()");
  await page.waitFor("document.documentElement.dataset.theme === 'light' && getComputedStyle(document.querySelector('.card')).backgroundColor === 'rgb(255, 255, 255)'", 5000);
  const light = await themeSnapshot();
  eq('selecting Light sets the light theme', light.theme, 'light');
  eq('theme selector reflects light', light.selectValue, 'light');
  eq('light theme persisted to localStorage', light.stored, 'light');
  ok('light theme changes the card and body background colors', light.cardBg !== first.cardBg && light.bodyBg !== first.bodyBg, `${light.cardBg} / ${light.bodyBg}`);
  ok('toast confirms Light theme', (await page.evaluate("document.getElementById('toast').textContent")).includes('Light theme enabled'));
  const lightContrast = { muted: contrast(light.mutedColor, light.cardBg), body: contrast(light.bodyColor, light.bodyBg), faint: contrast(light.faintColor, light.bodyBg) };
  ok('light muted text contrast >= 4.5', lightContrast.muted >= 4.5, lightContrast.muted.toFixed(2));
  ok('light body text contrast >= 7', lightContrast.body >= 7, lightContrast.body.toFixed(2));
  ok('light faint text contrast >= 4.5', lightContrast.faint >= 4.5, lightContrast.faint.toFixed(2));
  await page.send('Page.reload', { ignoreCache: true });
  await page.waitFor("document.readyState === 'complete' && document.documentElement.dataset.theme === 'light' && document.getElementById('cf-theme-select')", 15000);
  await sleep(80);
  const reloaded = await themeSnapshot();
  eq('light theme survives reload', reloaded.theme, 'light');
  eq('theme selector stays light after reload', reloaded.selectValue, 'light');
  eq('persisted storage remains light', reloaded.stored, 'light');
  await page.evaluate("(() => { const s=document.getElementById('cf-theme-select'); s.value='dark'; s.dispatchEvent(new Event('change',{bubbles:true})); return true; })()");
  await page.waitFor("document.documentElement.dataset.theme === 'dark' && getComputedStyle(document.querySelector('.card')).backgroundColor === 'rgb(17, 28, 45)'", 5000);
  const backDark = await themeSnapshot();
  eq('switching back selects dark', backDark.theme, 'dark');
  eq('dark preference persisted', backDark.stored, 'dark');
  eq('dark background restored', backDark.cardBg, first.cardBg);

  console.log('\n== OpenPGP armor identifier ==');
  await page.evaluate("document.getElementById('cf-format-openpgp').click(); true");
  await sleep(80);
  await page.evaluate(`(() => { const el=document.getElementById('cf-secret-input'); el.value='openpgp identifier test passphrase 2026'; el.dispatchEvent(new Event('input',{bubbles:true})); return true; })()`);
  await page.evaluate("document.getElementById('cf-mode-encrypt').click(); true");
  await sleep(40);
  await page.evaluate("(() => { const el=document.getElementById('cf-enc-plaintext-input'); el.value='OpenPGP identifier test'; el.dispatchEvent(new Event('input',{bubbles:true})); return true; })()");
  await page.evaluate("document.getElementById('cf-encrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-encrypt-btn').disabled && document.getElementById('cf-enc-status').textContent.startsWith('Encrypted')", 60000);
  const armor = await page.evaluate("document.getElementById('cf-enc-armor-out').textContent");
  const armorLines = armor.trim().split('\n');
  eq('OpenPGP armor starts with PGP message header', armorLines[0], '-----BEGIN PGP MESSAGE-----');
  eq('OpenPGP armor carries the implementation identifier', armorLines[1], 'Version: Cipherforge Multi-Format Encryptor');
  eq('blank line follows the OpenPGP armor header', armorLines[2], '');
  ok('OpenPGP armor still carries its CRC-24 line', /^=[A-Za-z0-9+/]{4}$/.test(armorLines[armorLines.length - 2]), armorLines[armorLines.length - 2]);
  await page.evaluate("document.getElementById('cf-enc-send-to-dec-btn').click(); true");
  await page.waitFor("document.getElementById('cf-decrypt-panel').hidden === false && document.getElementById('cf-armor-input').value.startsWith('-----BEGIN PGP MESSAGE-----')", 10000);
  await page.evaluate("document.getElementById('cf-decrypt-btn').click(); true");
  await page.waitFor("!document.getElementById('cf-decrypt-btn').disabled && (document.getElementById('cf-overall-status').textContent.startsWith('Verified') || !document.getElementById('cf-error-box').hidden)", 60000);
  const dec = await page.evaluate("({status:document.getElementById('cf-overall-status').textContent, error:document.getElementById('cf-error-box').hidden ? '' : document.getElementById('cf-error-box').textContent, preview:document.getElementById('cf-plaintext-out').textContent})");
  ok('OpenPGP armor with identifier still decrypts', dec.error === '' && dec.status.startsWith('Verified') && dec.preview === 'OpenPGP identifier test', dec.status + ' ' + dec.error);

  console.log('\n== Responsive overflow after font increase ==');
  await page.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
  await sleep(180);
  const mobile = await page.evaluate("({innerWidth, scrollWidth: document.documentElement.scrollWidth, overflows: [...document.querySelectorAll('body *')].filter(el => { const r=el.getBoundingClientRect(); return r.width>0 && (r.right>innerWidth+1 || r.left<-1); }).slice(0,10).map(el => (el.id ? '#'+el.id : el.tagName+'.'+el.className))})");
  ok('no horizontal overflow at 390px with 25% larger text', mobile.scrollWidth <= mobile.innerWidth + 1 && mobile.overflows.length === 0, JSON.stringify(mobile));

  console.log('TOTAL UI refresh checks passed:', checks);
} finally {
  await page.close();
}
