// Shared discovery helpers for the browser test harness. Every external tool
// can be overridden with an environment variable; otherwise common locations
// and PATH are searched.
import { existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

function onPath(names) {
  const exts = process.platform === 'win32' ? ['', '.exe', '.cmd', '.bat'] : [''];
  for (const dir of (process.env.PATH || '').split(delimiter).filter(Boolean)) {
    for (const name of names) {
      for (const ext of exts) {
        const candidate = join(dir, name + ext);
        if (existsSync(candidate)) return candidate;
      }
    }
  }
  return null;
}

const firstExisting = (candidates) => candidates.find((p) => p && existsSync(p)) || null;

function findWinGetAge() {
  const base = join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Packages');
  if (!existsSync(base)) return null;
  for (const entry of readdirSync(base)) {
    if (!entry.startsWith('FiloSottile.age_')) continue;
    const found = firstExisting([join(base, entry, 'age', 'age.exe')]);
    if (found) return found;
  }
  return null;
}

export const CHROME_PATH = process.env.CHROME_PATH || firstExisting([
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
]) || onPath(['chrome', 'google-chrome', 'chromium', 'msedge']);

export const GPG_PATH = process.env.GPG_PATH || firstExisting([
  'C:/Program Files/Git/usr/bin/gpg.exe',
  'C:/Program Files (x86)/Git/usr/bin/gpg.exe',
  'C:/Program Files/GnuPG/bin/gpg.exe',
]) || onPath(['gpg', 'gpg2']);

const gpgDir = GPG_PATH ? dirname(GPG_PATH) : '';
export const GPG_CONF_PATH = process.env.GPG_CONF_PATH || firstExisting([
  gpgDir ? join(gpgDir, process.platform === 'win32' ? 'gpgconf.exe' : 'gpgconf') : null,
]) || onPath(['gpgconf']);

export const AGE_PATH = process.env.AGE_PATH || onPath(['age']) || findWinGetAge();
const ageDir = AGE_PATH ? dirname(AGE_PATH) : '';
export const AGE_KEYGEN_PATH = process.env.AGE_KEYGEN_PATH || firstExisting([
  ageDir ? join(ageDir, process.platform === 'win32' ? 'age-keygen.exe' : 'age-keygen') : null,
]) || onPath(['age-keygen']);

export const PYTHON_PATH = process.env.PYTHON_PATH || onPath(['python', 'python3', 'py']) || 'python';

export function requireTool(name, value) {
  if (!value) throw new Error(`Missing required tool: ${name}. Set ${name}_PATH or install it on PATH.`);
  return value;
}

// Clean a generated-work directory. Windows search indexers can briefly hold a
// file with delete denied; in that case remove what is removable and let the
// caller overwrite the known fixture files in place.
export function resetDir(dir) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    if (e.code !== 'EPERM' && e.code !== 'EBUSY') throw e;
    if (existsSync(dir)) {
      for (const entry of readdirSync(dir)) {
        try { rmSync(join(dir, entry), { recursive: true, force: true }); } catch (_) {}
      }
    }
  }
  mkdirSync(dir, { recursive: true });
}
