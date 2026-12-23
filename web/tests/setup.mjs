#!/usr/bin/env node
// Build the test fixtures into the ignored .build/web-prod work directory.
// Run from the repository root: node web/tests/setup.mjs
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REPO_ROOT, CHROME_PATH, GPG_PATH, GPG_CONF_PATH, AGE_PATH, AGE_KEYGEN_PATH, PYTHON_PATH } from './tools.mjs';

process.chdir(REPO_ROOT);
const work = resolve('.build/web-prod');
mkdirSync(work, { recursive: true });

function run(label, command, args, options = {}) {
  console.log(`\n== setup: ${label} ==`);
  const r = spawnSync(command, args, { cwd: REPO_ROOT, stdio: 'inherit', env: process.env, ...options });
  if (r.error) throw new Error(`${label} could not start: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`${label} failed with exit code ${r.status}`);
}
const local = (name) => fileURLToPath(new URL('./' + name, import.meta.url));

console.log('Tools discovered:');
console.log('  CHROME_PATH     =', CHROME_PATH);
console.log('  GPG_PATH        =', GPG_PATH);
console.log('  GPG_CONF_PATH   =', GPG_CONF_PATH);
console.log('  AGE_PATH        =', AGE_PATH);
console.log('  AGE_KEYGEN_PATH =', AGE_KEYGEN_PATH);
console.log('  PYTHON_PATH     =', PYTHON_PATH);
if (!CHROME_PATH) throw new Error('No Chrome/Edge found. Set CHROME_PATH.');
if (!GPG_PATH || !GPG_CONF_PATH) throw new Error('GnuPG not found. Set GPG_PATH and GPG_CONF_PATH.');
if (!AGE_PATH || !AGE_KEYGEN_PATH) throw new Error('age/age-keygen not found. Set AGE_PATH and AGE_KEYGEN_PATH.');

// Build the Go CLI used by the Cipherforge fixture generator and cross-checks.
const cfo = resolve(work, 'cfo.exe');
const go = spawnSync('go', ['version'], { encoding: 'utf8' });
if (go.status === 0) {
  run('build cfo CLI', 'go', ['build', '-trimpath', '-o', cfo, './cmd/cfo']);
} else if (existsSync(cfo)) {
  console.warn('go was not found; reusing existing .build/web-prod/cfo.exe');
} else {
  throw new Error('The Go toolchain is required to build the cfo CLI test fixture tool (or place a prebuilt cfo.exe at .build/web-prod/cfo.exe).');
}

run('Cipherforge fixtures', process.execPath, [local('make-cipherforge-fixtures.mjs')]);
run('OpenPGP fixtures', process.execPath, [local('make-openpgp-fixtures.mjs')]);
run('age fixtures', process.execPath, [local('make-age-fixtures.mjs')]);
run('hardening fixtures', process.execPath, [local('make-hardening-fixtures.mjs')]);
run('OpenPGP decompression-bomb fixture', process.execPath, [local('make-openpgp-bomb.mjs')]);
console.log('\nFixture setup complete.');
