import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, rmSync, copyFileSync, statSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { GPG_PATH, GPG_CONF_PATH, resetDir } from './tools.mjs';

const gpg = GPG_PATH;
const gpgconf = GPG_CONF_PATH;
if (!gpg || !gpgconf) throw new Error('GnuPG not found. Set GPG_PATH and GPG_CONF_PATH.');
const fixtures = resolve('.build/web-prod/fixtures');
const dir = resolve('.build/web-prod/pgp-fixtures');
resetDir(dir);
const home = mkdtempSync(join(tmpdir(), 'cfo-gpg-'));
const msys = (p) => '/c/' + resolve(p).replace(/\\/g, '/').slice(3);
const homeM = msys(home);
const env = { ...process.env, GNUPGHOME: homeM };
const passphrase = 'OpenPGP GPG test passphrase 2026';
const sha = (b) => createHash('sha256').update(b).digest('hex');

function run(args, pass = passphrase) {
  const mapped = args.map((a) => (/^[A-Za-z]:[\\/]/.test(a) ? msys(a) : a));
  const r = spawnSync(gpg, ['--homedir', homeM, '--batch', '--yes', '--no-tty', '--pinentry-mode', 'loopback', '--passphrase', pass, ...mapped], { encoding: 'utf8', env });
  if (r.status !== 0) throw new Error(`gpg ${args.join(' ')} failed (${r.status}): ${r.stderr}`);
  return r;
}
function encrypt(plainName, outName, { armor = false, algo = 'AES256', pass = passphrase } = {}) {
  const out = join(dir, outName);
  run(['--symmetric', '--cipher-algo', algo, '--s2k-digest-algo', 'SHA256', ...(armor ? ['--armor'] : []), '--output', out, join(fixtures, plainName)], pass);
  return out;
}

const manifest = { dir, passphrase, cases: {} };
const add = (id, plainName, file, patch) => {
  const p = readFileSync(join(fixtures, plainName));
  const info = { plaintext: plainName, file, plaintextSize: p.length, sha256: sha(p) };
  Object.assign(info, patch || {});
  manifest.cases[id] = info;
};

add('hello-asc', 'hello.txt', 'hello.txt.asc'); encrypt('hello.txt', 'hello.txt.asc', { armor: true });
add('hello-gpg', 'hello.txt', 'hello.txt.gpg'); encrypt('hello.txt', 'hello.txt.gpg');
add('allbytes-gpg', 'allbytes.bin', 'allbytes.bin.gpg'); encrypt('allbytes.bin', 'allbytes.bin.gpg');
add('empty-asc', 'empty.bin', 'empty.bin.asc'); encrypt('empty.bin', 'empty.bin.asc', { armor: true });
add('multi-gpg', 'multi-2.5m.bin', 'multi-2.5m.bin.gpg'); encrypt('multi-2.5m.bin', 'multi-2.5m.bin.gpg');
add('aes128-asc', 'hello.txt', 'aes128.asc'); encrypt('hello.txt', 'aes128.asc', { armor: true, algo: 'AES128' });
add('aes192-gpg', 'hello.txt', 'aes192.gpg'); encrypt('hello.txt', 'aes192.gpg', { algo: 'AES192' });

// Tamper with the binary ciphertext after the armor is absent (so only the
// OpenPGP MDC can catch it).
const good = readFileSync(join(dir, 'hello.txt.gpg'));
const bad = Buffer.from(good); bad[bad.length - 20] ^= 0x01;
writeFileSync(join(dir, 'tamper-integrity.gpg'), bad);
add('tamper-integrity', 'hello.txt', 'tamper-integrity.gpg', { expectFailure: true });

// An armored copy with the optional checksum line removed.
const asc = readFileSync(join(dir, 'hello.txt.asc'), 'utf8');
const noCrc = asc.replace(/\n=[A-Za-z0-9+/]{4}\n-----END PGP MESSAGE-----/, '\n-----END PGP MESSAGE-----');
if (noCrc === asc) throw new Error('armor checksum line not found');
writeFileSync(join(dir, 'hello-nocrc.asc'), noCrc);
add('hello-nocrc', 'hello.txt', 'hello-nocrc.asc');

// A corrupted CRC must be rejected at the armor layer.
const lines = asc.split('\n');
const crcIdx = lines.findIndex((l) => /^=[A-Za-z0-9+/]{4}$/.test(l));
lines[crcIdx] = lines[crcIdx].slice(0, 1) + (lines[crcIdx][1] === 'A' ? 'B' : 'A') + lines[crcIdx].slice(2);
writeFileSync(join(dir, 'hello-badcrc.asc'), lines.join('\n'));
add('hello-badcrc', 'hello.txt', 'hello-badcrc.asc', { expectFailure: true });

// Verify with OpenPGP.js in Node what these files look like.
const openpgp = await import('./vendor-openpgp/openpgp.min.mjs');
for (const id of ['hello-asc', 'hello-gpg', 'empty-asc', 'multi-gpg', 'aes128-asc', 'aes192-gpg', 'tamper-integrity']) {
  const entry = manifest.cases[id];
  try {
    const raw = readFileSync(join(dir, entry.file));
    const message = entry.file.endsWith('.asc')
      ? await openpgp.readMessage({ armoredMessage: raw.toString('utf8') })
      : await openpgp.readMessage({ binaryMessage: new Uint8Array(raw) });
    const packets = message.packets.map((p) => ({ version: p.version, ske: p.sessionKeyEncryptionAlgorithm, ska: p.sessionKeyAlgorithm, cipher: p.cipherAlgorithm, aead: p.aeadAlgorithm, s2k: p.s2k && { type: p.s2k.type, alg: p.s2k.algorithm, c: p.s2k.c } }));
    const keys = await openpgp.decryptSessionKeys({ message, passwords: [passphrase] });
    const alg = keys.map((k) => k.algorithm);
    let outcome = 'not attempted';
    try { const r = await openpgp.decrypt({ message, sessionKeys: keys, format: 'binary' }); outcome = `ok ${r.data.length}`; } catch (e) { outcome = 'error: ' + e.message; }
    keys.forEach((k) => k.data.fill(0));
    console.log(id, JSON.stringify({ packets, alg, outcome }));
  } catch (e) {
    console.log(id, 'INSPECT ERROR', e.message);
  }
}

writeFileSync(join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2));
spawnSync(gpgconf, ['--homedir', homeM, '--kill', 'all'], { encoding: 'utf8', env });
try { rmSync(home, { recursive: true, force: true }); } catch (e) { console.log('note: temp gnupg home left:', home, e.message); }
console.log('WROTE', join(dir, 'manifest.json'), JSON.stringify(Object.fromEntries(Object.entries(manifest.cases).map(([k, v]) => [k, [v.plaintextSize, statSync(join(dir, v.file)).size]]))));
