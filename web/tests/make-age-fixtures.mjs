import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PYTHON_PATH, AGE_PATH, AGE_KEYGEN_PATH, resetDir } from './tools.mjs';
import { loadAgeForNode, FAST_AGE_SCRYPT_LOG_N } from './age-node.mjs';

const root = process.cwd();
const age = AGE_PATH;
const ageKeygen = AGE_KEYGEN_PATH;
const python = PYTHON_PATH;
const ptyHelper = fileURLToPath(new URL('./age-cli-pty.py', import.meta.url));
if (!age || !ageKeygen) throw new Error('age/age-keygen not found. Set AGE_PATH and AGE_KEYGEN_PATH.');
const fixtures = resolve('.build/web-prod/fixtures');
const dir = resolve('.build/web-prod/age-fixtures');
resetDir(dir);
const passphrase = 'age symmetric web test passphrase 2026';
const ageLib = loadAgeForNode();

function agePty(mode, pass, args, label) {
  const r = spawnSync(python, [ptyHelper, mode, pass, ...args], { encoding: 'utf8', timeout: 120000, env: { ...process.env, AGE_PATH: age } });
  if (r.status !== 0) throw new Error(`age CLI ${label} failed (${r.status}): ${r.stdout} ${r.stderr}`);
  return r.stdout;
}

function encryptFile(plainName, outName, { armor = false } = {}) {
  const out = join(dir, outName);
  rmSync(out, { force: true });
  agePty('encrypt', passphrase, [...(armor ? ['--armor'] : []), '-o', out, join(fixtures, plainName)], outName);
  if (!existsSync(out)) throw new Error('age CLI did not create ' + out);
}

async function encryptFast(plainName, outName, { armor = false } = {}) {
  const plaintext = new Uint8Array(readFileSync(join(fixtures, plainName)));
  const encrypter = new ageLib.Encrypter();
  encrypter.setScryptWorkFactor(FAST_AGE_SCRYPT_LOG_N);
  encrypter.setPassphrase(passphrase);
  const ciphertext = await encrypter.encrypt(plaintext);
  writeFileSync(join(dir, outName), armor ? ageLib.armor.encode(ciphertext) : ciphertext);
}

const sha = (b) => createHash('sha256').update(b).digest('hex');
const cases = {};
function add(id, plainName, file, extra = {}) {
  const p = readFileSync(join(fixtures, plainName));
  cases[id] = { plaintext: plainName, file, plaintextSize: p.length, sha256: sha(p), ...extra };
}

// Fast fixtures use the same official age-encryption library at logN 14 so the
// browser suite spends its time on behavior rather than 29 repeated logN-18
// scrypt runs. A real age CLI binary fixture and the browser default-work-
// factor tests below keep full-cost interoperability covered.
add('hello-binary', 'hello.txt', 'hello.txt.age'); await encryptFast('hello.txt', 'hello.txt.age');
add('hello-armor', 'hello.txt', 'hello.txt.age.asc'); await encryptFast('hello.txt', 'hello.txt.age.asc', { armor: true });
add('allbytes-binary', 'allbytes.bin', 'allbytes.bin.age'); await encryptFast('allbytes.bin', 'allbytes.bin.age');
add('empty-binary', 'empty.bin', 'empty.bin.age'); await encryptFast('empty.bin', 'empty.bin.age');
add('empty-armor', 'empty.bin', 'empty.bin.age.asc'); await encryptFast('empty.bin', 'empty.bin.age.asc', { armor: true });
add('multi-binary', 'multi-2.5m.bin', 'multi-2.5m.bin.age'); await encryptFast('multi-2.5m.bin', 'multi-2.5m.bin.age');

// One real age CLI fixture at the default work factor for CLI→browser interop.
add('cli-binary', 'hello.txt', 'hello-cli.age'); encryptFile('hello.txt', 'hello-cli.age');

// Non-symmetric recipient: generate an age X25519 key and encrypt to it.
const keyPath = join(dir, 'x25519-key.txt');
const kg = spawnSync(ageKeygen, ['-o', keyPath], { encoding: 'utf8' });
if (kg.status !== 0) throw new Error('age-keygen failed: ' + kg.stderr);
let publicKey = (kg.stderr.match(/age1[0-9a-z]+/) || [])[0];
if (!publicKey) {
  // age-keygen writes its public key to stderr; derive it from the key file's comment if needed.
  const m = readFileSync(keyPath, 'utf8').match(/public key: (age1[0-9a-z]+)/i);
  if (!m) throw new Error('Could not find generated age recipient: ' + kg.stderr + kg.stdout);
  publicKey = m[1];
}
const xout = join(dir, 'hello-x25519.age');
const xr = spawnSync(age, ['-r', publicKey, '-o', xout, join(fixtures, 'hello.txt')], { encoding: 'utf8' });
if (xr.status !== 0) throw new Error('age X25519 encrypt failed: ' + xr.stderr);
add('x25519-binary', 'hello.txt', 'hello-x25519.age', { expectFailure: true, nonSymmetric: true });

// Tamper with payload while keeping the header intact.
const good = readFileSync(join(dir, 'hello.txt.age'));
let b = Buffer.from(good); b[b.length - 10] ^= 0x01;
writeFileSync(join(dir, 'tamper-payload.age'), b);
add('tamper-payload', 'hello.txt', 'tamper-payload.age', { expectFailure: true });

// Tamper with the header MAC (the first Base64 character of the 43-char MAC).
let text = good.toString('latin1');
const macLine = text.match(/\n--- ([A-Za-z0-9+/]{43})\n/);
if (!macLine) throw new Error('MAC line not found');
const badMac = (macLine[1][0] === 'A' ? 'B' : 'A') + macLine[1].slice(1);
const tamperedMac = Buffer.from(text.replace(macLine[0], '\n--- ' + badMac + '\n'), 'latin1');
writeFileSync(join(dir, 'tamper-hmac.age'), tamperedMac);
add('tamper-hmac', 'hello.txt', 'tamper-hmac.age', { expectFailure: true });

// Truncated payload: header and HMAC remain valid, payload is incomplete.
writeFileSync(join(dir, 'truncated.age'), good.subarray(0, good.length - 12));
add('truncated', 'hello.txt', 'truncated.age', { expectFailure: true });

// Invalid version line.
const badVersion = Buffer.from(good.toString('latin1').replace('age-encryption.org/v1', 'age-encryption.org/v9'), 'latin1');
writeFileSync(join(dir, 'bad-version.age'), badVersion);
add('bad-version', 'hello.txt', 'bad-version.age', { expectFailure: true });

// Armor with one Base64 body character changed (header-integrity path).
const armorText = readFileSync(join(dir, 'hello.txt.age.asc'), 'utf8');
const armorLines = armorText.split('\n');
const bodyIdx = armorLines.findIndex((l) => /^[A-Za-z0-9+/=]{20,}$/.test(l));
armorLines[bodyIdx] = (armorLines[bodyIdx][0] === 'A' ? 'B' : 'A') + armorLines[bodyIdx].slice(1);
writeFileSync(join(dir, 'tampered-armor.asc'), armorLines.join('\n'));
add('tampered-armor', 'hello.txt', 'tampered-armor.asc', { expectFailure: true });

// Armored file with the PEM footer removed.
writeFileSync(join(dir, 'bad-armor-footer.asc'), armorText.replace('-----END AGE ENCRYPTED FILE-----\n', ''));
add('bad-armor-footer', 'hello.txt', 'bad-armor-footer.asc', { expectFailure: true });

writeFileSync(join(dir, 'manifest.json'), JSON.stringify({ passphrase, recipient: publicKey, cases }, null, 2));
console.log('passphrase', JSON.stringify(passphrase));
console.log('recipient', publicKey);
for (const [id, c] of Object.entries(cases)) if (c.file) console.log(id, c.file, statSync(join(dir, c.file)).size);
