#!/usr/bin/env node
// Run the complete tracked browser test suite.
//   node web/tests/run-all.mjs            # setup fixtures + all suites (including 64 MiB slow tests)
//   node web/tests/run-all.mjs --fast     # skip the 64 MiB slow suites
//   node web/tests/run-all.mjs --no-setup # reuse fixtures already in .build/web-prod
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REPO_ROOT, CHROME_PATH } from './tools.mjs';

process.chdir(REPO_ROOT);
const args = new Set(process.argv.slice(2));
const fast = args.has('--fast');
const noSetup = args.has('--no-setup');
const local = (name) => fileURLToPath(new URL('./' + name, import.meta.url));
const failures = [];

function run(label, command, commandArgs) {
  console.log(`\n========== ${label} ==========`);
  const r = spawnSync(command, commandArgs, { cwd: REPO_ROOT, stdio: 'inherit', env: process.env });
  if (r.error || r.status !== 0) {
    console.error(`FAILED: ${label} (${r.error ? r.error.message : 'exit ' + r.status})`);
    failures.push(label);
  }
}

if (!CHROME_PATH) {
  console.error('No Chromium-based browser found. Set CHROME_PATH.');
  process.exit(1);
}
if (!noSetup) {
  run('fixture setup', process.execPath, [local('setup.mjs')]);
  if (failures.length) process.exit(1);
}
const required = ['.build/web-prod/fixtures/manifest.json', '.build/web-prod/pgp-fixtures/manifest.json', '.build/web-prod/age-fixtures/manifest.json', '.build/web-prod/hardening/compressed-bomb.pgp'];
if (required.some((p) => !existsSync(resolve(REPO_ROOT, p)))) {
  console.error('Test fixtures are missing. Run `node web/tests/setup.mjs` (or omit --no-setup).');
  process.exit(1);
}

run('static self-containment verifier', process.execPath, [resolve(REPO_ROOT, 'web/verify.mjs')]);

const suites = [
  ['CipherForge interoperability', 'cipherforge.test.mjs'],
  ['OpenPGP interoperability', 'openpgp.test.mjs'],
  ['age interoperability', 'age.test.mjs'],
  ['UI behaviour', 'ui.test.mjs'],
  ['UI refresh: theme, typography, introduction, grouping', 'ui-refresh.test.mjs'],
  ['passphrase generator formats', 'password-generator.test.mjs'],
  ['hardening resource limits', 'hardening.test.mjs'],
  ['offline self-containment', 'offline.test.mjs'],
  ['CipherForge self-test + controls', 'selftest-cipherforge.mjs'],
  ['OpenPGP self-test', 'selftest-openpgp.mjs'],
  ['age self-test', 'selftest-age.mjs'],
  ['basic smoke', 'smoke.mjs'],
];
if (!fast) {
  suites.push(
    ['64 MiB CipherForge', 'max-size-cipherforge.mjs'],
    ['64 MiB OpenPGP', 'max-size-openpgp.mjs'],
    ['64 MiB age', 'max-size-age.mjs'],
  );
}
for (const [label, file] of suites) run(label, process.execPath, [local(file)]);

console.log('\n========================================');
if (failures.length) {
  console.error(`FAILED SUITES (${failures.length}): ${failures.join(', ')}`);
  process.exit(1);
}
console.log(`ALL ${suites.length + 1} TEST GROUPS PASSED${fast ? ' (fast mode: 64 MiB suites skipped)' : ''}.`);
