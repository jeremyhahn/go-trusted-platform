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

// Codex round 13 P1 on #2509: only a successful report list proves a device
// was never collected; a failed lookup shows "Reports unavailable".
const reports = read('attestation-reports.spec.ts');
const fleetAt = reports.indexOf("test.describe('Fleet table attestation column");
const failedAt = reports.indexOf('} else if (!res.ok()) {', fleetAt);
const neverAt = reports.indexOf("toContainText('Never collected')", fleetAt);
assert.ok(fleetAt >= 0 && neverAt >= 0, 'the fleet case checks Never collected');
assert.ok(failedAt >= 0, 'the fleet case branches on a failed report list');
assert.ok(failedAt < neverAt, 'the failed-list branch comes before the never-collected one');
assert.ok(reports.slice(failedAt, neverAt).includes("getByText('Reports unavailable')"),
  'a failed report list shows Reports unavailable');

console.log('attestation-port.check: ok');
