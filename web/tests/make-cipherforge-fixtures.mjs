import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { writeFileSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { resetDir } from './tools.mjs';

const root = resolve('.build/web-prod');
const cfo = join(root, 'cfo.exe');
const dir = join(root, 'fixtures');
resetDir(dir);

function pattern(n, seed = 7) {
  const a = new Uint8Array(n);
  let x = seed >>> 0;
  for (let i = 0; i < n; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    a[i] = x >>> 24;
  }
  return a;
}

const inputs = {
  'empty.bin': new Uint8Array(0),
  'hello.txt': new TextEncoder().encode('Hello, Cipherforge!\nUnicode: café — ✓ 🚀\nLine three.\n'),
  'allbytes.bin': Uint8Array.from({ length: 1024 }, (_, i) => i & 255),
  'embedded-nul.bin': new TextEncoder().encode('before\u0000after'),
  'exact-1m.bin': pattern(1048576),
  'over-1m.bin': pattern(1048577),
  'multi-2.5m.bin': pattern(Math.floor(2.5 * 1024 * 1024)),
};
for (const [name, bytes] of Object.entries(inputs)) writeFileSync(join(dir, name), bytes);

function run(args) {
  const r = spawnSync(cfo, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (r.status !== 0) {
    throw new Error(`cfo ${args.join(' ')} failed (${r.status}): ${r.stderr}\n${r.stdout}`);
  }
  return r.stdout;
}

const manifest = {};
for (const name of Object.keys(inputs)) {
  for (const armor of [false, true]) {
    if (armor && !['empty.bin', 'hello.txt', 'multi-2.5m.bin', 'embedded-nul.bin'].includes(name)) continue;
    const tag = armor ? `${name}.asc` : name;
    const out = join(dir, `${name}.cfo${armor ? '.asc' : ''}`);
    const secretText = run(['-e', join(dir, name), '-q', '-f', ...(armor ? ['-b'] : []), '-o', out]).replace(/\s+/g, '');
    if (!/^[A-Z2-7-]+$/.test(secretText)) throw new Error(`unexpected secret output: ${JSON.stringify(secretText.slice(0, 80))}`);
    const secretFile = join(dir, `${tag}.secret.txt`);
    writeFileSync(secretFile, secretText + '\n');
    const plainOut = join(dir, `${tag}.cli-decrypted`);
    run(['-d', out, '-q', '-f', ...(armor ? ['-b'] : []), '-s', secretFile, '-o', plainOut]);
    const ok = createHash('sha256').update(readFileSync(plainOut)).digest('hex') ===
      createHash('sha256').update(readFileSync(join(dir, name))).digest('hex');
    if (!ok) throw new Error(`Go CLI roundtrip mismatch for ${tag}`);
    manifest[tag] = {
      plaintext: name, ciphertext: `${name}.cfo${armor ? '.asc' : ''}`, secret: `${tag}.secret.txt`,
      armor, plaintextSize: inputs[name].length, ciphertextSize: readFileSync(out).length,
      sha256: createHash('sha256').update(inputs[name]).digest('hex'),
    };
  }
}
writeFileSync(join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2));
console.log(JSON.stringify(manifest, null, 2));
