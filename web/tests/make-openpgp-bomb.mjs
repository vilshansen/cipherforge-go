import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import * as openpgp from './vendor-openpgp/openpgp.min.mjs';

const dir = resolve('.build/web-prod/hardening');
mkdirSync(dir, { recursive: true });
const passphrase = 'openpgp compressed bomb passphrase';
const size = 70 * 1024 * 1024;
const big = new Uint8Array(size);
const message = await openpgp.createMessage({ binary: big });
const encrypted = await openpgp.encrypt({
  message,
  passwords: [passphrase],
  format: 'binary',
  config: {
    preferredSymmetricAlgorithm: openpgp.enums.symmetric.aes256,
    preferredCompressionAlgorithm: openpgp.enums.compression.zlib,
    aeadProtect: false,
  },
});
writeFileSync(resolve(dir, 'compressed-bomb.pgp'), encrypted);
console.log('compressed-bomb.pgp', encrypted.length, 'bytes for', size, 'bytes plaintext');
const parsed = await openpgp.readMessage({ binaryMessage: encrypted });
const keys = await openpgp.decryptSessionKeys({ message: parsed, passwords: [passphrase] });
try {
  const ok = await openpgp.decrypt({ message: parsed, sessionKeys: keys, format: 'binary' });
  console.log('unrestricted decrypt bytes', ok.data.length);
} catch (e) { console.log('unrestricted decrypt error', e.message); }
keys.forEach((k) => k.data.fill(0));
try {
  const parsed2 = await openpgp.readMessage({ binaryMessage: encrypted, config: { maxDecompressedMessageSize: 65 * 1024 * 1024 } });
  const keys2 = await openpgp.decryptSessionKeys({ message: parsed2, passwords: [passphrase], config: { maxDecompressedMessageSize: 65 * 1024 * 1024 } });
  const bad = await openpgp.decrypt({ message: parsed2, sessionKeys: keys2, format: 'binary', config: { maxDecompressedMessageSize: 65 * 1024 * 1024, allowUnauthenticatedMessages: false } });
  console.log('limited decrypt unexpectedly returned', bad.data.length);
} catch (e) { console.log('limited decrypt error:', e.message); }
