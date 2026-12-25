#!/usr/bin/env node
// Run the tracked browser test suite with parallel workers.
//   node web/tests/run-all.mjs             # fast suites; regenerates fixtures only when needed
//   node web/tests/run-all.mjs --slow      # also run the 64 MiB suites
//   node web/tests/run-all.mjs --jobs=4    # set worker count (default: up to 4)
//   node web/tests/run-all.mjs --setup     # force fixture regeneration
//   node web/tests/run-all.mjs --no-setup  # reuse current fixtures (never regenerate)
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REPO_ROOT, CHROME_PATH } from './tools.mjs';

process.chdir(REPO_ROOT);
const cliArgs = process.argv.slice(2);
const hasFlag = (name) => cliArgs.includes(name);
const jobsArg = cliArgs.find((arg) => /^--jobs=\d+$/.test(arg));
const jobs = jobsArg ? Math.max(1, Number(jobsArg.split('=')[1])) : Math.max(1, Math.min(4, availableParallelism()));
const includeSlow = hasFlag('--slow') && !hasFlag('--fast');
const noSetup = hasFlag('--no-setup');
const forceSetup = hasFlag('--setup');
const local = (name) => fileURLToPath(new URL('./' + name, import.meta.url));

function runSync(label, command, commandArgs) {
  console.log(`\n========== ${label} ==========`);
  const r = spawnSync(command, commandArgs, { cwd: REPO_ROOT, stdio: 'inherit', env: process.env });
  if (r.error || r.status !== 0) {
    console.error(`FAILED: ${label} (${r.error ? r.error.message : 'exit ' + r.status})`);
    return false;
  }
  return true;
}

if (!CHROME_PATH) {
  console.error('No Chromium-based browser found. Set CHROME_PATH.');
  process.exit(1);
}

const requiredFixtures = [
  '.build/web-prod/fixtures/manifest.json',
  '.build/web-prod/pgp-fixtures/manifest.json',
  '.build/web-prod/age-fixtures/manifest.json',
  '.build/web-prod/hardening/compressed-bomb.pgp',
];
const fixtureGenerators = [
  'setup.mjs',
  'make-cipherforge-fixtures.mjs',
  'make-openpgp-fixtures.mjs',
  'make-age-fixtures.mjs',
  'make-hardening-fixtures.mjs',
  'make-openpgp-bomb.mjs',
  'age-node.mjs',
].map(local);
const fixturesReady = requiredFixtures.every((p) => existsSync(resolve(REPO_ROOT, p)));
let fixturesStale = false;
if (fixturesReady) {
  const oldest = Math.min(...requiredFixtures.map((p) => statSync(resolve(REPO_ROOT, p)).mtimeMs));
  const newestGenerator = Math.max(...fixtureGenerators.map((p) => statSync(p).mtimeMs));
  fixturesStale = newestGenerator > oldest;
}
if (!noSetup && (forceSetup || !fixturesReady || fixturesStale)) {
  if (!runSync('fixture setup', process.execPath, [local('setup.mjs')])) process.exit(1);
} else {
  if (!fixturesReady) {
    console.error('Test fixtures are missing. Run `node web/tests/setup.mjs` (or omit --no-setup).');
    process.exit(1);
  }
  console.log('Reusing existing test fixtures (pass --setup to regenerate).');
}

if (!runSync('static self-containment verifier', process.execPath, [resolve(REPO_ROOT, 'web/verify.mjs')])) process.exit(1);

const suites = [
  ['CipherForge interoperability', 'cipherforge.test.mjs'],
  ['age interoperability', 'age.test.mjs'],
  ['OpenPGP interoperability', 'openpgp.test.mjs'],
  ['passphrase generator formats', 'password-generator.test.mjs'],
  ['offline self-containment', 'offline.test.mjs'],
  ['hardening resource limits', 'hardening.test.mjs'],
  ['UI refresh: theme, typography, introduction, grouping', 'ui-refresh.test.mjs'],
  ['UI behaviour', 'ui.test.mjs'],
  ['CipherForge self-test + controls', 'selftest-cipherforge.mjs'],
  ['OpenPGP self-test', 'selftest-openpgp.mjs'],
  ['age self-test', 'selftest-age.mjs'],
  ['basic smoke', 'smoke.mjs'],
];
if (includeSlow) {
  suites.push(
    ['64 MiB CipherForge', 'max-size-cipherforge.mjs'],
    ['64 MiB OpenPGP', 'max-size-openpgp.mjs'],
    ['64 MiB age', 'max-size-age.mjs'],
  );
}

function runSuite(label, file) {
  return new Promise((resolveRun) => {
    const started = Date.now();
    const child = spawn(process.execPath, [local(file)], { cwd: REPO_ROOT, env: process.env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let settled = false;
    child.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
    child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
    const finish = (code, error) => {
      if (settled) return;
      settled = true;
      const elapsed = (Date.now() - started) / 1000;
      console.log(`\n========== ${label} — ${elapsed.toFixed(1)}s ==========`);
      if (stdout) process.stdout.write(stdout);
      if (stderr) process.stderr.write(stderr);
      const ok = code === 0 && !error;
      if (!ok) console.error(`FAILED: ${label} (${error ? error.message : 'exit ' + code})`);
      resolveRun({ label, ok, elapsed });
    };
    child.on('error', (error) => finish(null, error));
    child.on('close', (code) => finish(code));
  });
}

console.log(`\nRunning ${suites.length} test groups with ${Math.min(jobs, suites.length)} parallel workers...`);
const overallStart = Date.now();
let next = 0;
const failures = [];
const completed = [];
async function worker() {
  for (;;) {
    const index = next++;
    if (index >= suites.length) return;
    const [label, file] = suites[index];
    const result = await runSuite(label, file);
    completed.push(result);
    if (!result.ok) failures.push(result);
  }
}
await Promise.all(Array.from({ length: Math.min(jobs, suites.length) }, () => worker()));

const totalElapsed = (Date.now() - overallStart) / 1000;
console.log('\n========================================');
console.log(`Completed ${completed.length} test groups in ${totalElapsed.toFixed(1)}s (jobs=${Math.min(jobs, suites.length)}).`);
if (failures.length) {
  console.error(`FAILED SUITES (${failures.length}):`);
  for (const f of failures) console.error(`  ${f.label} (${f.elapsed.toFixed(1)}s)`);
  process.exitCode = 1;
} else {
  console.log(`ALL ${suites.length + 1} TEST GROUPS PASSED${includeSlow ? ' (including 64 MiB slow suites)' : ' (fast mode; pass --slow for 64 MiB suites)'}.`);
}
