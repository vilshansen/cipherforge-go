// Test-only: load the exact vendored age-encryption browser bundle from the
// self-contained page so fixture generation and speed-ups use the shipped code.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

let cached = null;
export function loadAgeForNode() {
  if (cached) return cached;
  const here = dirname(fileURLToPath(import.meta.url));
  const html = readFileSync(join(here, '..', 'cipherforge_web.html'), 'utf8');
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  const ageScript = scripts.find((s) => s.includes('age-encryption v0.4.0'));
  if (!ageScript) throw new Error('The inline age-encryption bundle was not found in the app.');
  cached = new Function(ageScript + '\nreturn age;')();
  return cached;
}

// Fixture-only scrypt work factor. Production encryption remains logN 18 and
// is still exercised by the dedicated default-work-factor test and max-size suite.
export const FAST_AGE_SCRYPT_LOG_N = 14;

// Patch only the test browser's Encrypter instance behavior. Decryption still
// performs the exact header-declared scrypt cost; the reduced cost belongs to
// the test fixture/work factor, never to production code.
export async function enableFastAgeEncryption(page, maxLogN = FAST_AGE_SCRYPT_LOG_N) {
  await page.evaluate(`(() => {
    const proto = globalThis.age.Encrypter.prototype;
    if (proto.__cfOriginalSetScryptWorkFactor) return true;
    const original = proto.setScryptWorkFactor;
    proto.__cfOriginalSetScryptWorkFactor = original;
    proto.setScryptWorkFactor = function (requested) {
      return original.call(this, Math.min(requested, ${Number(maxLogN)}));
    };
    return true;
  })()`);
}
