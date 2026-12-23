import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { CHROME_PATH } from './tools.mjs';

const CHROME = CHROME_PATH;

export async function openPage(url, options = {}) {
  if (!CHROME) throw new Error('No Chrome/Edge executable found. Set CHROME_PATH to a Chromium-based browser.');
  const width = options.width || 1280;
  const height = options.height || 960;
  const downloadDir = options.downloadDir ? resolve(options.downloadDir) : null;
  if (downloadDir) {
    rmSync(downloadDir, { recursive: true, force: true });
    mkdirSync(downloadDir, { recursive: true });
  }
  const profile = resolve('.build/web-prod/profiles', 'profile-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(36).slice(2));
  mkdirSync(profile, { recursive: true });
  const child = spawn(CHROME, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
    '--disable-extensions', '--disable-background-networking', '--disable-sync', '--disable-component-update',
    '--disable-features=Translate,MediaRouter,OptimizationHints,AutofillServerCommunication',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank',
  ], { stdio: 'ignore' });

  let exited = false;
  child.once('exit', () => { exited = true; });
  const portFile = `${profile}/DevToolsActivePort`;
  for (let i = 0; i < 150 && !existsSync(portFile) && !exited; i++) await sleep(100);
  if (!existsSync(portFile)) {
    try { child.kill(); } catch {}
    throw new Error('Chrome did not expose a DevTools port');
  }
  const [port] = readFileSync(portFile, 'utf8').trim().split(/\r?\n/);
  let target = null;
  for (let i = 0; i < 50 && !target; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      target = list.find((t) => t.type === 'page');
    } catch (_) {}
    if (!target) await sleep(100);
  }
  if (!target) {
    try { child.kill(); } catch {}
    throw new Error('Chrome did not expose a page target');
  }

  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('CDP socket failed to open')); });
  let nextId = 0;
  const pending = new Map();
  const waiters = new Map();
  const events = [];
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve: ok, reject: bad, timer } = pending.get(msg.id);
      clearTimeout(timer);
      pending.delete(msg.id);
      if (msg.error) bad(new Error(`CDP ${msg.error.message} (${JSON.stringify(msg.error.data || '')})`));
      else ok(msg.result);
    } else if (msg.method) {
      events.push(msg);
      const list = waiters.get(msg.method);
      if (list && list.length) list.shift()(msg.params);
    }
  };
  const send = (method, params = {}) => new Promise((ok, bad) => {
    const id = ++nextId;
    const timer = setTimeout(() => { pending.delete(id); bad(new Error('CDP timeout for ' + method)); }, 120000);
    pending.set(id, { resolve: ok, reject: bad, timer });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const waitEvent = (method, timeoutMs = 10000) => new Promise((ok, bad) => {
    if (!waiters.has(method)) waiters.set(method, []);
    const list = waiters.get(method);
    const timer = setTimeout(() => { const i = list.indexOf(handler); if (i >= 0) list.splice(i, 1); bad(new Error('Timed out waiting for ' + method)); }, timeoutMs);
    function handler(p) { clearTimeout(timer); ok(p); }
    list.push(handler);
  });
  const evaluate = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) {
      const d = r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'evaluation threw';
      throw new Error('Page evaluation failed: ' + d);
    }
    return r.result?.value;
  };
  const waitFor = async (expression, timeoutMs = 15000, intervalMs = 40) => {
    const start = Date.now();
    let last;
    while (Date.now() - start < timeoutMs) {
      last = await evaluate(expression);
      if (last) return last;
      await sleep(intervalMs);
    }
    throw new Error('Timed out waiting for condition: ' + expression);
  };

  await send('Page.enable');
  await send('Runtime.enable');
  await send('Log.enable');
  await send('Network.enable');
  await send('DOM.enable');
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  if (options.offline) {
    await send('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
  }
  if (downloadDir) {
    const r = await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloadDir, eventsEnabled: true });
    if (r.error) throw new Error('Could not enable downloads');
  }
  await send('Page.navigate', { url });
  await waitFor("document.readyState === 'complete' && document.getElementById('cf-secret-hint') && document.getElementById('cf-secret-hint').textContent.length > 0", 15000);
  await sleep(150);

  const api = {
    send, evaluate, waitFor, events, waitEvent, downloadDir, profile, child, ws,
    async setFileInput(selector, files) {
      const { root } = await send('DOM.getDocument', { depth: 1 });
      const { nodeId } = await send('DOM.querySelector', { nodeId: root.nodeId, selector });
      if (!nodeId) throw new Error('File input not found: ' + selector);
      await send('DOM.setFileInputFiles', { files: files.map((f) => resolve(f)), nodeId });
    },
    async screenshot(path) {
      const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
      const { writeFileSync, mkdirSync: mk } = await import('node:fs');
      mk(resolve(path, '..'), { recursive: true });
      writeFileSync(path, Buffer.from(r.data, 'base64'));
    },
    async close() {
      try { await Promise.race([send('Browser.close'), sleep(1500)]); } catch (_) {}
      try { ws.close(); } catch (_) {}
      await sleep(300);
      try { child.kill(); } catch (_) {}
      await sleep(200);
      try { rmSync(profile, { recursive: true, force: true }); } catch (_) {}
    },
  };
  return api;
}
