import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const dir = resolve('.build/web-prod/hardening');
mkdirSync(dir, { recursive: true });
const good = readFileSync(resolve('.build/web-prod/age-fixtures/hello.txt.age'));
const text = good.toString('latin1');
const modified = text.replace(/(-> scrypt [A-Za-z0-9+/]+ )\d+\n/, (_, prefix) => prefix + '19\n');
if (modified === text) throw new Error('scrypt work factor not found in age fixture');
writeFileSync(resolve(dir, 'age-logn19.age'), Buffer.from(modified, 'latin1'));

// Non-canonical age armor: valid Base64/PEM-ish lines but wrapped at 48
// characters instead of the canonical 64 permitted by age's strict parser.
const asc = readFileSync(resolve('.build/web-prod/age-fixtures/hello.txt.age.asc'), 'utf8');
const lines = asc.trim().split('\n');
const body = lines.slice(1, -1).join('');
const wrapped = [];
for (let i = 0; i < body.length; i += 48) wrapped.push(body.slice(i, i + 48));
writeFileSync(resolve(dir, 'age-noncanonical.asc'), ['-----BEGIN AGE ENCRYPTED FILE-----', ...wrapped, '-----END AGE ENCRYPTED FILE-----', ''].join('\n'));
console.log('hardening fixtures written');
