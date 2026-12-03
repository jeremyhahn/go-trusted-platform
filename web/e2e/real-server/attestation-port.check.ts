/**
 * Unit check of the attestation ports, without a browser or a server:
 *
 *   node web/e2e/real-server/attestation-port.check.ts
 *
 * (Node strips the types.) Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const read = (name: string) => fs.readFileSync(path.join(import.meta.dirname, name), 'utf8');

// Codex round 13 P1 on #2509: a failed device read is no proof that no
// certificate was recorded; every read must succeed and name the seeded id.
const cert = read('attest-cert-record.spec.ts');
assert.ok(cert.includes('async function readDevice('), 'attest-cert-record reads the device through readDevice');
assert.ok(!/sdk\.device\.getDevice\(/.test(cert.replace(/async function readDevice\([\s\S]*?\n}\n/, '')),
  'every device read goes through readDevice');
assert.ok(cert.includes('expect(res.success, '), 'readDevice requires a successful read');
assert.ok(cert.includes('expect(String(device.id)).toBe(id)'), 'readDevice requires the seeded device id');

console.log('attestation-port.check: ok');
